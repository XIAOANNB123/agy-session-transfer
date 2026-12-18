import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import {
  closeSync,
  fstatSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { dirname } from 'node:path';

const V1_KDF_INFO = Buffer.from('agy-session-transfer-v1', 'utf8');
const V2_PAYLOAD_KDF_INFO = Buffer.from('agy-session-transfer-v2-payload', 'utf8');
const V2_META_KDF_INFO = Buffer.from('agy-session-transfer-v2-meta', 'utf8');
const V2_MAGIC = Buffer.from('AGYS2', 'ascii');
const MAX_HEADER_BYTES = 65536;
const CHUNK_SIZE = 65536;

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${token}`);
    }
    const key = token.slice(2);
    if (i + 1 >= argv.length) {
      throw new Error(`Missing value for --${key}`);
    }
    args[key] = argv[i + 1];
    i += 1;
  }
  return args;
}

function requireArg(args, name) {
  const val = args[name];
  if (typeof val !== 'string' || val.length === 0) {
    throw new Error(`Missing required argument --${name}`);
  }
  return val;
}

function validateHeaderString(val, label) {
  if (typeof val !== 'string' || val.length === 0) {
    throw new Error(`Invalid or empty ${label}`);
  }
  if (/[\r\n\0]/.test(val)) {
    throw new Error(`${label} must not contain control or newline characters`);
  }
  return val;
}

function readKeyHex(keyFilePath) {
  const hex = readFileSync(keyFilePath, 'utf8').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error('Secret key must be exactly 64 hex characters (32 bytes)');
  }
  return Buffer.from(hex, 'hex');
}

function deriveKey(masterKey, salt, info) {
  const derived = hkdfSync('sha256', masterKey, salt, info, 32);
  return Buffer.from(derived);
}

function sleepSyncMs(ms) {
  const buf = new SharedArrayBuffer(4);
  Atomics.wait(new Int32Array(buf), 0, 0, ms);
}

function renameWithRetry(srcPath, dstPath, attempts = 5) {
  for (let i = 0; i < attempts; i += 1) {
    try {
      renameSync(srcPath, dstPath);
      return;
    } catch (err) {
      const code = err?.code;
      if ((code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') && i + 1 < attempts) {
        sleepSyncMs(25 * (i + 1));
        continue;
      }
      throw err;
    }
  }
}

function makeTempPath(targetPath) {
  const nonce = randomBytes(6).toString('hex');
  return `${targetPath}.tmp.${process.pid}.${nonce}`;
}

function safeUnlink(filePath) {
  try {
    unlinkSync(filePath);
  } catch {
    // Ignore cleanup errors for non-existent temp files.
  }
}

function writeAllSync(fd, buf) {
  let offset = 0;
  while (offset < buf.length) {
    const written = writeSync(fd, buf, offset, buf.length - offset);
    if (written <= 0) {
      throw new Error('Short write to output file');
    }
    offset += written;
  }
}

function readExactSync(fd, length, position) {
  const out = Buffer.allocUnsafe(length);
  let offset = 0;
  while (offset < length) {
    const n = readSync(fd, out, offset, length - offset, position + offset);
    if (n <= 0) {
      throw new Error('Unexpected EOF while reading encrypted bundle');
    }
    offset += n;
  }
  return out;
}

function readV2HeaderFromFd(fd, fileSize) {
  if (fileSize < 9 + 16) {
    throw new Error('Encrypted v2 bundle is truncated');
  }
  const prefix = readExactSync(fd, 9, 0);
  if (!prefix.subarray(0, 5).equals(V2_MAGIC)) {
    return null;
  }
  const headerLen = prefix.readUInt32BE(5);
  if (headerLen < 2 || headerLen > MAX_HEADER_BYTES) {
    throw new Error(`Invalid v2 header length: ${headerLen}`);
  }
  if (9 + headerLen + 16 > fileSize) {
    throw new Error('Encrypted v2 bundle header exceeds file size');
  }
  const headerBytes = readExactSync(fd, headerLen, 9);
  let header;
  try {
    header = JSON.parse(headerBytes.toString('utf8'));
  } catch (err) {
    throw new Error(`Corrupt v2 header JSON: ${err.message}`);
  }
  if (!header || typeof header !== 'object') {
    throw new Error('Invalid v2 header object');
  }
  return { header, headerBytes, payloadStart: 9 + headerLen };
}

function validateV2Header(header, expectedProject) {
  if (header.v !== 2 || header.alg !== 'aes-256-gcm' || header.kdf !== 'hkdf-sha256') {
    throw new Error(
      `Unsupported v2 envelope format or algorithm: v=${header.v}, alg=${header.alg}, kdf=${header.kdf}`
    );
  }
  const project = validateHeaderString(header.project, 'project');
  const deviceId = validateHeaderString(header.deviceId, 'deviceId');
  const createdAt = validateHeaderString(header.createdAt, 'createdAt');
  if (typeof expectedProject === 'string' && expectedProject.length > 0 && project !== expectedProject) {
    throw new Error(`Project mismatch: envelope project=${project}, expected=${expectedProject}`);
  }
  const salt = Buffer.from(String(header.salt || ''), 'base64');
  const iv = Buffer.from(String(header.iv || ''), 'base64');
  if (salt.length !== 16 || iv.length !== 12) {
    throw new Error('Invalid salt or IV length in v2 header');
  }
  return { project, deviceId, createdAt, salt, iv };
}

function encryptMetaBlock(masterKey, salt, project, deviceId, createdAt, metaJsonStr) {
  const parsed = JSON.parse(metaJsonStr);
  const plainMeta = Buffer.from(JSON.stringify(parsed), 'utf8');
  const metaKey = deriveKey(masterKey, salt, V2_META_KDF_INFO);
  const metaIv = randomBytes(12);
  const metaAad = Buffer.from(`${project}\n${deviceId}\n${createdAt}`, 'utf8');
  const cipher = createCipheriv('aes-256-gcm', metaKey, metaIv);
  cipher.setAAD(metaAad);
  const ct = Buffer.concat([cipher.update(plainMeta), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    iv: metaIv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ct.toString('base64'),
  };
}

function decryptMetaBlock(masterKey, salt, project, deviceId, createdAt, metaObj) {
  if (!metaObj || typeof metaObj !== 'object') {
    return {};
  }
  const metaIv = Buffer.from(String(metaObj.iv || ''), 'base64');
  const metaTag = Buffer.from(String(metaObj.tag || ''), 'base64');
  const metaCt = Buffer.from(String(metaObj.ct || ''), 'base64');
  if (metaIv.length !== 12 || metaTag.length !== 16) {
    throw new Error('Invalid encrypted metadata IV or tag length');
  }
  const metaKey = deriveKey(masterKey, salt, V2_META_KDF_INFO);
  const metaAad = Buffer.from(`${project}\n${deviceId}\n${createdAt}`, 'utf8');
  const decipher = createDecipheriv('aes-256-gcm', metaKey, metaIv);
  decipher.setAAD(metaAad);
  decipher.setAuthTag(metaTag);
  const plain = Buffer.concat([decipher.update(metaCt), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

function handleEncrypt(args) {
  const keyFile = requireArg(args, 'key-file');
  const inPath = requireArg(args, 'in');
  const outPath = requireArg(args, 'out');
  const project = validateHeaderString(requireArg(args, 'project'), 'project');
  const deviceId = validateHeaderString(requireArg(args, 'device'), 'device');
  const createdAt = validateHeaderString(requireArg(args, 'created-at'), 'created-at');
  const metaJsonStr = args['meta-json'];

  const masterKey = readKeyHex(keyFile);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const payloadKey = deriveKey(masterKey, salt, V2_PAYLOAD_KDF_INFO);

  const header = {
    v: 2,
    alg: 'aes-256-gcm',
    kdf: 'hkdf-sha256',
    project,
    deviceId,
    createdAt,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
  };
  if (typeof metaJsonStr === 'string' && metaJsonStr.length > 0) {
    header.meta = encryptMetaBlock(masterKey, salt, project, deviceId, createdAt, metaJsonStr);
  }

  const headerBytes = Buffer.from(JSON.stringify(header), 'utf8');
  if (headerBytes.length > MAX_HEADER_BYTES) {
    throw new Error(`Header exceeds maximum allowed size (${MAX_HEADER_BYTES} bytes)`);
  }

  const lenBuf = Buffer.allocUnsafe(4);
  lenBuf.writeUInt32BE(headerBytes.length, 0);

  const cipher = createCipheriv('aes-256-gcm', payloadKey, iv);
  // Authenticate the entire serialized v2 header bytes (covers v, alg, kdf, project, deviceId, createdAt, salt, iv, meta).
  cipher.setAAD(headerBytes);

  mkdirSync(dirname(outPath), { recursive: true });
  const tmpPath = makeTempPath(outPath);
  let inFd = null;
  let outFd = null;
  try {
    inFd = openSync(inPath, 'r');
    outFd = openSync(tmpPath, 'w');
    writeAllSync(outFd, V2_MAGIC);
    writeAllSync(outFd, lenBuf);
    writeAllSync(outFd, headerBytes);

    const buf = Buffer.allocUnsafe(CHUNK_SIZE);
    while (true) {
      const n = readSync(inFd, buf, 0, CHUNK_SIZE, null);
      if (n <= 0) {
        break;
      }
      const encChunk = cipher.update(buf.subarray(0, n));
      if (encChunk.length > 0) {
        writeAllSync(outFd, encChunk);
      }
    }
    const finalChunk = cipher.final();
    if (finalChunk.length > 0) {
      writeAllSync(outFd, finalChunk);
    }
    const tag = cipher.getAuthTag();
    writeAllSync(outFd, tag);
    fsyncSync(outFd);
    closeSync(outFd);
    outFd = null;
    closeSync(inFd);
    inFd = null;
    renameWithRetry(tmpPath, outPath);
  } catch (err) {
    if (outFd !== null) {
      try {
        closeSync(outFd);
      } catch {
        // ignore
      }
    }
    if (inFd !== null) {
      try {
        closeSync(inFd);
      } catch {
        // ignore
      }
    }
    safeUnlink(tmpPath);
    throw err;
  }
}

function handleDecryptV1(masterKey, inPath, outPath, expectedProject) {
  const env = JSON.parse(readFileSync(inPath, 'utf8'));
  if (!env || typeof env !== 'object') {
    throw new Error('Invalid encrypted envelope JSON');
  }
  if (env.v !== 1 || env.alg !== 'aes-256-gcm' || env.kdf !== 'hkdf-sha256') {
    throw new Error(`Unsupported envelope format or algorithm: v=${env.v}, alg=${env.alg}, kdf=${env.kdf}`);
  }
  const project = validateHeaderString(env.project, 'project');
  const deviceId = validateHeaderString(env.deviceId, 'deviceId');
  if (typeof expectedProject === 'string' && expectedProject.length > 0 && project !== expectedProject) {
    throw new Error(`Project mismatch: envelope project=${project}, expected=${expectedProject}`);
  }
  const salt = Buffer.from(String(env.salt || ''), 'base64');
  const iv = Buffer.from(String(env.iv || ''), 'base64');
  const tag = Buffer.from(String(env.tag || ''), 'base64');
  const ciphertext = Buffer.from(String(env.ciphertext || ''), 'base64');
  if (salt.length !== 16 || iv.length !== 12 || tag.length !== 16) {
    throw new Error('Invalid salt, IV, or GCM tag length in v1 envelope');
  }

  const key = deriveKey(masterKey, salt, V1_KDF_INFO);
  const aad = Buffer.from(`${project}\n${deviceId}`, 'utf8');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

  mkdirSync(dirname(outPath), { recursive: true });
  const tmpPath = makeTempPath(outPath);
  let outFd = null;
  try {
    outFd = openSync(tmpPath, 'w');
    writeAllSync(outFd, plaintext);
    fsyncSync(outFd);
    closeSync(outFd);
    outFd = null;
    renameWithRetry(tmpPath, outPath);
  } catch (err) {
    if (outFd !== null) {
      try {
        closeSync(outFd);
      } catch {
        // ignore
      }
    }
    safeUnlink(tmpPath);
    throw err;
  }
}

function handleDecrypt(args) {
  const keyFile = requireArg(args, 'key-file');
  const inPath = requireArg(args, 'in');
  const outPath = requireArg(args, 'out');
  const expectedProject = args['expected-project'];

  const masterKey = readKeyHex(keyFile);

  let inFd = null;
  let outFd = null;
  let tmpPath = null;
  try {
    inFd = openSync(inPath, 'r');
    const st = fstatSync(inFd);
    const fileSize = st.size;

    let v2 = null;
    if (fileSize >= 5) {
      const magicProbe = readExactSync(inFd, 5, 0);
      if (magicProbe.equals(V2_MAGIC)) {
        v2 = readV2HeaderFromFd(inFd, fileSize);
      }
    }

    if (!v2) {
      closeSync(inFd);
      inFd = null;
      handleDecryptV1(masterKey, inPath, outPath, expectedProject);
      return;
    }

    const { salt, iv } = validateV2Header(v2.header, expectedProject);
    const payloadEnd = fileSize - 16;
    const tag = readExactSync(inFd, 16, payloadEnd);
    const payloadKey = deriveKey(masterKey, salt, V2_PAYLOAD_KDF_INFO);
    const decipher = createDecipheriv('aes-256-gcm', payloadKey, iv);
    decipher.setAAD(v2.headerBytes);
    decipher.setAuthTag(tag);

    mkdirSync(dirname(outPath), { recursive: true });
    tmpPath = makeTempPath(outPath);
    outFd = openSync(tmpPath, 'w');

    const buf = Buffer.allocUnsafe(CHUNK_SIZE);
    let pos = v2.payloadStart;
    while (pos < payloadEnd) {
      const toRead = Math.min(CHUNK_SIZE, payloadEnd - pos);
      const n = readSync(inFd, buf, 0, toRead, pos);
      if (n <= 0) {
        throw new Error('Unexpected EOF while streaming encrypted payload');
      }
      pos += n;
      const plainChunk = decipher.update(buf.subarray(0, n));
      if (plainChunk.length > 0) {
        writeAllSync(outFd, plainChunk);
      }
    }
    const finalChunk = decipher.final();
    if (finalChunk.length > 0) {
      writeAllSync(outFd, finalChunk);
    }

    fsyncSync(outFd);
    closeSync(outFd);
    outFd = null;
    closeSync(inFd);
    inFd = null;
    renameWithRetry(tmpPath, outPath);
  } catch (err) {
    if (outFd !== null) {
      try {
        closeSync(outFd);
      } catch {
        // ignore
      }
    }
    if (inFd !== null) {
      try {
        closeSync(inFd);
      } catch {
        // ignore
      }
    }
    if (tmpPath) {
      safeUnlink(tmpPath);
    }
    throw err;
  }
}

function handleDecryptMeta(args) {
  const keyFile = requireArg(args, 'key-file');
  const inPath = requireArg(args, 'in');
  const expectedProject = args['expected-project'];

  const masterKey = readKeyHex(keyFile);
  let inFd = null;
  try {
    inFd = openSync(inPath, 'r');
    const st = fstatSync(inFd);
    const v2 = readV2HeaderFromFd(inFd, st.size);
    if (!v2) {
      process.stdout.write('{}\n');
      return;
    }
    const { project, deviceId, createdAt, salt } = validateV2Header(v2.header, expectedProject);
    const meta = decryptMetaBlock(masterKey, salt, project, deviceId, createdAt, v2.header.meta);
    process.stdout.write(`${JSON.stringify(meta)}\n`);
  } finally {
    if (inFd !== null) {
      try {
        closeSync(inFd);
      } catch {
        // ignore
      }
    }
  }
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  if (command === 'genkey') {
    if (rest.length > 0) {
      throw new Error('genkey takes no arguments');
    }
    process.stdout.write(`${randomBytes(32).toString('hex')}\n`);
    return;
  }
  if (command === 'encrypt') {
    handleEncrypt(parseArgs(rest));
    return;
  }
  if (command === 'decrypt') {
    handleDecrypt(parseArgs(rest));
    return;
  }
  if (command === 'decrypt-meta') {
    handleDecryptMeta(parseArgs(rest));
    return;
  }
  throw new Error(`Unknown command: ${command || '(none)'}`);
}

try {
  main();
} catch (err) {
  process.stderr.write(`${err?.message || String(err)}\n`);
  process.exit(1);
}
