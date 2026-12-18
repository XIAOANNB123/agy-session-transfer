import base64
import json
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[1] / "scripts" / "crypto_helper.mjs"
V2_MAGIC = b"AGYS2"


def _parse_v2_header(path: Path) -> tuple[dict, int]:
    raw = path.read_bytes()
    assert raw[:5] == V2_MAGIC, f"Expected AGYS2 magic, got {raw[:5]!r}"
    (header_len,) = struct.unpack(">I", raw[5:9])
    header = json.loads(raw[9 : 9 + header_len].decode("utf-8"))
    return header, 9 + header_len


class TestCryptoHelper(unittest.TestCase):
    def test_v2_binary_streaming_roundtrip_opaque_header_and_meta(self):
        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "secret.key"
            gen = subprocess.run(
                ["node", str(HELPER), "genkey"],
                capture_output=True,
                text=True,
                check=True,
            )
            key_hex = gen.stdout.strip()
            self.assertEqual(len(key_hex), 64)
            int(key_hex, 16)
            key_file.write_text(key_hex, encoding="utf-8")

            src = Path(td) / "plain.zip"
            enc = Path(td) / "out.session.enc"
            dst = Path(td) / "decoded.zip"
            meta_in = {
                "conversationId": "11111111-2222-3333-4444-555555555555",
                "title": "Secret Pilot Title",
                "stepCount": 42,
                "lastModifiedTime": "2026-12-17T15:29:00Z",
            }
            # >128 KiB payload to exercise multi-chunk streaming
            src.write_bytes(b"SECRET_PAYLOAD_12345" * 10000)

            subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "encrypt",
                    "--key-file",
                    str(key_file),
                    "--in",
                    str(src),
                    "--out",
                    str(enc),
                    "--project",
                    "_sync_pilot",
                    "--device",
                    "desktop-a",
                    "--created-at",
                    "2026-12-17T15:30:00Z",
                    "--meta-json",
                    json.dumps(meta_in),
                ],
                check=True,
            )

            raw_bytes = enc.read_bytes()
            self.assertTrue(raw_bytes.startswith(V2_MAGIC))
            # No plaintext payload or sensitive meta anywhere on disk
            self.assertNotIn(b"SECRET_PAYLOAD", raw_bytes)
            self.assertNotIn(b"Secret Pilot Title", raw_bytes)
            self.assertNotIn(b"11111111-2222-3333-4444-555555555555", raw_bytes)
            # No Base64 bloat: encrypted file must be close to raw payload size + small framing
            self.assertLess(len(raw_bytes), len(src.read_bytes()) + 4096)

            header, header_end = _parse_v2_header(enc)
            self.assertEqual(header["v"], 2)
            self.assertEqual(header["alg"], "aes-256-gcm")
            self.assertEqual(header["kdf"], "hkdf-sha256")
            self.assertEqual(header["project"], "_sync_pilot")
            self.assertEqual(header["deviceId"], "desktop-a")
            self.assertEqual(header["createdAt"], "2026-12-17T15:30:00Z")
            self.assertIn("meta", header)
            # Header must remain tiny so SMB list reads only a bounded prefix
            self.assertLess(header_end, 4096)

            # decrypt-meta reads ONLY header and returns decrypted metadata
            meta_proc = subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "decrypt-meta",
                    "--key-file",
                    str(key_file),
                    "--in",
                    str(enc),
                    "--expected-project",
                    "_sync_pilot",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(meta_proc.stdout), meta_in)

            subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "decrypt",
                    "--key-file",
                    str(key_file),
                    "--in",
                    str(enc),
                    "--out",
                    str(dst),
                    "--expected-project",
                    "_sync_pilot",
                ],
                check=True,
            )
            self.assertEqual(dst.read_bytes(), src.read_bytes())

    def test_tamper_wrong_key_aad_swap_and_created_at_replay_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            key1 = Path(td) / "k1.key"
            key2 = Path(td) / "k2.key"
            key1.write_text("a" * 64, encoding="utf-8")
            key2.write_text("b" * 64, encoding="utf-8")
            src, enc, dst = Path(td) / "in.bin", Path(td) / "e.enc", Path(td) / "out.bin"
            src.write_bytes(b"hello streaming world")
            subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "encrypt",
                    "--key-file",
                    str(key1),
                    "--in",
                    str(src),
                    "--out",
                    str(enc),
                    "--project",
                    "_sync_pilot",
                    "--device",
                    "desktop-a",
                    "--created-at",
                    "2026-12-17T15:30:00Z",
                ],
                check=True,
            )

            # Wrong key
            r1 = subprocess.run(
                ["node", str(HELPER), "decrypt", "--key-file", str(key2), "--in", str(enc), "--out", str(dst)],
                capture_output=True,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertFalse(dst.exists())

            # Project mismatch
            r2 = subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "decrypt",
                    "--key-file",
                    str(key1),
                    "--in",
                    str(enc),
                    "--out",
                    str(dst),
                    "--expected-project",
                    "other_proj",
                ],
                capture_output=True,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertFalse(dst.exists())

            # Tampered createdAt inside v2 header MUST fail AAD auth check (anti-downgrade)
            raw = enc.read_bytes()
            header, header_end = _parse_v2_header(enc)
            header["createdAt"] = "2099-12-31T23:59:59Z"
            new_hb = json.dumps(header, separators=(",", ":")).encode("utf-8")
            tampered_ts = Path(td) / "tampered_ts.enc"
            tampered_ts.write_bytes(V2_MAGIC + struct.pack(">I", len(new_hb)) + new_hb + raw[header_end:])
            r_ts = subprocess.run(
                ["node", str(HELPER), "decrypt", "--key-file", str(key1), "--in", str(tampered_ts), "--out", str(dst)],
                capture_output=True,
            )
            self.assertNotEqual(r_ts.returncode, 0)
            self.assertFalse(dst.exists())

            # Tampered project inside v2 header MUST fail AAD auth check even when expected-project matches tampered value
            header_p, header_end_p = _parse_v2_header(enc)
            header_p["project"] = "other_proj"
            new_hb_p = json.dumps(header_p, separators=(",", ":")).encode("utf-8")
            tampered_p = Path(td) / "tampered_proj.enc"
            tampered_p.write_bytes(V2_MAGIC + struct.pack(">I", len(new_hb_p)) + new_hb_p + raw[header_end_p:])
            r_p = subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "decrypt",
                    "--key-file",
                    str(key1),
                    "--in",
                    str(tampered_p),
                    "--out",
                    str(dst),
                    "--expected-project",
                    "other_proj",
                ],
                capture_output=True,
            )
            self.assertNotEqual(r_p.returncode, 0)
            self.assertFalse(dst.exists())

            # Tampered ciphertext byte
            mut = bytearray(raw)
            mut[header_end] ^= 0xFF
            tampered_ct = Path(td) / "tampered_ct.enc"
            tampered_ct.write_bytes(bytes(mut))
            r3 = subprocess.run(
                ["node", str(HELPER), "decrypt", "--key-file", str(key1), "--in", str(tampered_ct), "--out", str(dst)],
                capture_output=True,
            )
            self.assertNotEqual(r3.returncode, 0)
            self.assertFalse(dst.exists())

    def test_backward_compatible_v1_json_decrypt_and_strict_salt_length(self):
        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "k.key"
            key_hex = "c" * 64
            key_file.write_text(key_hex, encoding="utf-8")
            enc_v1 = Path(td) / "legacy_v1.session.enc"
            dst = Path(td) / "out.bin"

            # Synthesize a valid v1 envelope using node:crypto directly
            gen_v1 = subprocess.run(
                [
                    "node",
                    "-e",
                    (
                        "const c=require('node:crypto'),fs=require('node:fs');"
                        "const mk=Buffer.from(process.argv[1],'hex');"
                        "const salt=c.randomBytes(16),iv=c.randomBytes(12);"
                        "const key=Buffer.from(c.hkdfSync('sha256',mk,salt,Buffer.from('agy-session-transfer-v1'),32));"
                        "const ci=c.createCipheriv('aes-256-gcm',key,iv);"
                        "ci.setAAD(Buffer.from('_sync_pilot\\ndesktop-a'));"
                        "const ct=Buffer.concat([ci.update(Buffer.from('LEGACY_V1_OK')),ci.final()]);"
                        "fs.writeFileSync(process.argv[2],JSON.stringify({"
                        "v:1,alg:'aes-256-gcm',kdf:'hkdf-sha256',project:'_sync_pilot',deviceId:'desktop-a',"
                        "createdAt:'2026-12-17T10:00:00Z',salt:salt.toString('base64'),iv:iv.toString('base64'),"
                        "tag:ci.getAuthTag().toString('base64'),ciphertext:ct.toString('base64')}));"
                    ),
                    key_hex,
                    str(enc_v1),
                ],
                check=True,
            )
            self.assertEqual(gen_v1.returncode, 0)

            subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "decrypt",
                    "--key-file",
                    str(key_file),
                    "--in",
                    str(enc_v1),
                    "--out",
                    str(dst),
                    "--expected-project",
                    "_sync_pilot",
                ],
                check=True,
            )
            self.assertEqual(dst.read_bytes(), b"LEGACY_V1_OK")

            # Reject oversized salt (>16 bytes)
            env = json.loads(enc_v1.read_text(encoding="utf-8"))
            env["salt"] = base64.b64encode(b"x" * 64).decode("ascii")
            bad_salt = Path(td) / "bad_salt.enc"
            bad_salt.write_text(json.dumps(env), encoding="utf-8")
            dst2 = Path(td) / "out2.bin"
            r_salt = subprocess.run(
                ["node", str(HELPER), "decrypt", "--key-file", str(key_file), "--in", str(bad_salt), "--out", str(dst2)],
                capture_output=True,
            )
            self.assertNotEqual(r_salt.returncode, 0)
            self.assertFalse(dst2.exists())

    def test_rejects_oversized_v2_header_dos_and_newline_in_aad_fields(self):
        with tempfile.TemporaryDirectory() as td:
            key_file = Path(td) / "k.key"
            key_file.write_text("d" * 64, encoding="utf-8")
            bad_hdr = Path(td) / "dos.session.enc"
            bad_hdr.write_bytes(V2_MAGIC + struct.pack(">I", 1024 * 1024) + b"{}" + b"\x00" * 32)
            dst = Path(td) / "out.bin"
            r1 = subprocess.run(
                ["node", str(HELPER), "decrypt", "--key-file", str(key_file), "--in", str(bad_hdr), "--out", str(dst)],
                capture_output=True,
            )
            self.assertNotEqual(r1.returncode, 0)
            self.assertFalse(dst.exists())

            src = Path(td) / "in.bin"
            src.write_bytes(b"abc")
            enc = Path(td) / "bad_proj.enc"
            r2 = subprocess.run(
                [
                    "node",
                    str(HELPER),
                    "encrypt",
                    "--key-file",
                    str(key_file),
                    "--in",
                    str(src),
                    "--out",
                    str(enc),
                    "--project",
                    "bad\nproj",
                    "--device",
                    "desktop-a",
                    "--created-at",
                    "2026-12-17T15:30:00Z",
                ],
                capture_output=True,
            )
            self.assertNotEqual(r2.returncode, 0)
            self.assertFalse(enc.exists())


if __name__ == "__main__":
    unittest.main()
