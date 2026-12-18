"""agy-session-transfer CLI & core library (Route X encrypted cold session migrator)."""

from __future__ import annotations

import argparse
import base64
from collections import deque
import csv
from datetime import datetime, timezone
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import pb_remap

CRYPTO_HELPER = SCRIPTS_DIR / "crypto_helper.mjs"
V2_MAGIC = b"AGYS2"
MAX_V2_HEADER_BYTES = 65536
MAX_V1_LIST_BYTES = 64 * 1024 * 1024
MAX_ZIP_MEMBERS = 50_000
MAX_ZIP_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap

MEDIA_SKIP_EXTENSIONS = {".mp4", ".wav", ".exe"}
MEDIA_SKIP_MAX_BYTES = 10 * 1024 * 1024
DEFAULT_ANTIGRAVITY_DIR = Path.home() / ".gemini" / "antigravity"
DEFAULT_CONFIG_DIR = Path.home() / ".gemini" / "config"
DEFAULT_PLUGIN_DATA_DIR = DEFAULT_ANTIGRAVITY_DIR / "plugin_data" / "agy-session-transfer"
DEFAULT_KEEP_BACKUPS = 10
DEFAULT_KEEP_REMOTE = 20

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_FORBIDDEN_SLUG_CHARS_RE = re.compile(r'[/\\:*?"<>|\x00-\x1f\x7f]')
_WIN_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_BACKUP_NAME_RE = re.compile(r"^(\d{8}-\d{6})(?:-(\d+))?$")


def _validate_identifier(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _SAFE_ID_RE.match(cleaned) or cleaned in {".", ".."}:
        raise ValueError(f"Invalid {label}: {value!r}")
    return cleaned


def _validate_project_slug(value: str) -> str:
    """Validate project folder slug allowing CJK/Unicode and internal spaces while blocking path hazards."""
    cleaned = value.strip()
    if not cleaned or len(cleaned) > 120:
        raise ValueError(f"Invalid project_slug: {value!r}")
    if cleaned in {".", ".."} or cleaned.endswith("."):
        raise ValueError(f"Invalid project_slug: {value!r}")
    if _FORBIDDEN_SLUG_CHARS_RE.search(cleaned):
        raise ValueError(f"Invalid project_slug: {value!r}")
    base_upper = cleaned.split(".")[0].upper()
    if base_upper in _WIN_RESERVED_NAMES:
        raise ValueError(f"Invalid project_slug (Windows reserved name): {value!r}")
    return cleaned


def _replace_with_retry(src: Path, dst: Path, attempts: int = 5) -> None:
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i + 1 < attempts:
                time.sleep(0.025 * (i + 1))
                continue
            raise
        except OSError as exc:
            if getattr(exc, "errno", None) in (13, 16) and i + 1 < attempts:
                time.sleep(0.025 * (i + 1))
                continue
            raise


def _make_tmp_path(target: Path) -> Path:
    return target.with_name(f"{target.name}.tmp.{os.getpid()}.{secrets.token_hex(4)}")


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _make_tmp_path(path)
    try:
        with tmp_path.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _replace_with_retry(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _write_text_atomic(path: Path, content: str) -> None:
    _write_bytes_atomic(path, content.encode("utf-8"))


def _copy_file_atomic(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = _make_tmp_path(dst)
    try:
        with src.open("rb") as rfh, tmp_path.open("wb") as wfh:
            shutil.copyfileobj(rfh, wfh, length=65536)
            wfh.flush()
            os.fsync(wfh.fileno())
        shutil.copystat(src, tmp_path)
        _replace_with_retry(tmp_path, dst)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


_CACHED_WIN_SID: str | None = None


def _get_windows_current_sid() -> str:
    global _CACHED_WIN_SID
    if _CACHED_WIN_SID is not None:
        return _CACHED_WIN_SID
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
        )
        if proc.returncode == 0:
            for row in csv.reader(proc.stdout.splitlines()):
                if len(row) >= 2 and row[1].strip().startswith("S-1-"):
                    _CACHED_WIN_SID = row[1].strip()
                    return _CACHED_WIN_SID
    except (OSError, subprocess.TimeoutExpired):
        pass
    _CACHED_WIN_SID = ""
    return ""


def _harden_secret_key_permissions(key_path: Path) -> None:
    """Best-effort restriction of secret.key permissions to the exact current user SID."""
    if os.name == "nt":
        sid = _get_windows_current_sid()
        if sid:
            try:
                subprocess.run(
                    ["icacls", str(key_path), "/inheritance:r", "/grant:r", f"*{sid}:(F)"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            except OSError:
                pass
    else:
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass


def _run_crypto_helper(args: list[str]) -> str:
    try:
        proc = subprocess.run(
            ["node", str(CRYPTO_HELPER), *args],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Node.js ('node') was not found on PATH. Install Node.js 16+ "
            "(e.g. `winget install OpenJS.NodeJS.LTS`) and reopen your terminal."
        ) from exc
    if proc.returncode != 0:
        msg = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise RuntimeError(f"crypto_helper.mjs {' '.join(args[:1])} failed: {msg}")
    return proc.stdout.strip()


def _load_local_config(plugin_data_dir: Path) -> dict:
    cfg_path = plugin_data_dir / "local-config.json"
    if not cfg_path.is_file():
        raise FileNotFoundError(
            f"Missing {cfg_path}. Run `python transfer.py init ...` first."
        )
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def init_config(
    plugin_data_dir: Path,
    device_id: str,
    shared_dir: Path,
    default_project: str,
    key_hex: str | None = None,
) -> dict:
    """Initialize local plugin configuration and shared secret key."""
    device = _validate_identifier(device_id, "device_id")
    project = _validate_project_slug(default_project)
    plugin_data_dir = Path(plugin_data_dir)
    shared_dir = Path(shared_dir)
    plugin_data_dir.mkdir(parents=True, exist_ok=True)
    (plugin_data_dir / "backups").mkdir(parents=True, exist_ok=True)

    key_path = plugin_data_dir / "secret.key"
    if key_hex is not None:
        final_key = key_hex.strip().lower()
        if not _HEX64_RE.match(final_key):
            raise ValueError("Secret key must be exactly 64 hex characters (32 bytes)")
        _write_text_atomic(key_path, f"{final_key}\n")
        _harden_secret_key_permissions(key_path)
        key_status = "provided"
    elif key_path.is_file():
        existing = key_path.read_text(encoding="utf-8").strip().lower()
        if not _HEX64_RE.match(existing):
            raise ValueError(f"Existing key file {key_path} is malformed; pass --key-stdin to replace it")
        final_key = existing
        _harden_secret_key_permissions(key_path)
        key_status = "existing"
    else:
        final_key = _run_crypto_helper(["genkey"]).lower()
        if not _HEX64_RE.match(final_key):
            raise RuntimeError("crypto_helper.mjs genkey returned invalid key")
        _write_text_atomic(key_path, f"{final_key}\n")
        _harden_secret_key_permissions(key_path)
        key_status = "generated"

    cfg_path = plugin_data_dir / "local-config.json"
    cfg_payload = {
        "deviceId": device,
        "sharedDir": str(shared_dir),
        "defaultProject": project,
    }
    _write_text_atomic(cfg_path, json.dumps(cfg_payload, indent=2, ensure_ascii=False) + "\n")

    return {
        **cfg_payload,
        "keyHex": final_key,
        "keyStatus": key_status,
        "configPath": str(cfg_path),
        "keyPath": str(key_path),
    }


def _stat_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return (st.st_size, st.st_mtime_ns)
    except FileNotFoundError:
        return None


def _check_sqlite_integrity(db_path: Path, label: str = "SQLite DB") -> None:
    con = sqlite3.connect(str(db_path))
    try:
        rows = con.execute("PRAGMA integrity_check").fetchall()
        if rows != [("ok",)]:
            raise RuntimeError(f"{label} failed integrity_check: {rows[:5]}")
    finally:
        con.close()


def _stage_sqlite_via_online_backup(src_db: Path, staged_db: Path) -> None:
    """Copy a live WAL/rollback SQLite DB transactionally via SQLite Online Backup API."""
    src_con = sqlite3.connect(f"file:{src_db.as_posix()}?mode=ro", uri=True)
    dst_con = sqlite3.connect(str(staged_db))
    try:
        src_con.execute("PRAGMA busy_timeout=5000")
        dst_con.execute("PRAGMA busy_timeout=5000")
        src_con.backup(dst_con, pages=100, sleep=0.01)
        dst_con.commit()
        dst_con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        dst_con.close()
        src_con.close()

    _check_sqlite_integrity(staged_db, label=f"Online-backed-up {src_db.name}")
    Path(f"{staged_db}-wal").unlink(missing_ok=True)
    Path(f"{staged_db}-shm").unlink(missing_ok=True)


def _stage_sqlite_via_file_copy_fallback(src_db: Path, staged_db: Path, max_attempts: int = 5) -> None:
    """Fallback WAL copy without -shm and with strict checkpoint assertion."""
    src_wal = Path(f"{src_db}-wal")
    src_journal = Path(f"{src_db}-journal")
    staged_wal = Path(f"{staged_db}-wal")
    staged_shm = Path(f"{staged_db}-shm")

    copied_clean = False
    for attempt in range(max_attempts):
        j_sig = _stat_sig(src_journal)
        if j_sig is not None and j_sig[0] > 0:
            time.sleep(0.05)
            continue

        db_before = _stat_sig(src_db)
        wal_before = _stat_sig(src_wal)
        if db_before is None:
            raise FileNotFoundError(f"SQLite source vanished: {src_db}")

        try:
            shutil.copy2(src_db, staged_db)
            if wal_before is not None:
                shutil.copy2(src_wal, staged_wal)
            else:
                staged_wal.unlink(missing_ok=True)
            staged_shm.unlink(missing_ok=True)
        except FileNotFoundError:
            staged_db.unlink(missing_ok=True)
            staged_wal.unlink(missing_ok=True)
            time.sleep(0.05)
            continue

        db_after = _stat_sig(src_db)
        wal_after = _stat_sig(src_wal)
        j_after = _stat_sig(src_journal)
        if db_before == db_after and wal_before == wal_after and (j_after is None or j_after[0] == 0):
            copied_clean = True
            break

        staged_db.unlink(missing_ok=True)
        staged_wal.unlink(missing_ok=True)
        if attempt + 1 < max_attempts:
            time.sleep(0.05 * (attempt + 1))

    if not copied_clean:
        raise RuntimeError(f"SQLite source modified concurrently across {max_attempts} attempts: {src_db}")

    con = sqlite3.connect(str(staged_db))
    try:
        con.execute("PRAGMA busy_timeout=5000")
        ckpt_row = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if ckpt_row and len(ckpt_row) >= 3:
            busy, log_frames, checkpointed = ckpt_row[0], ckpt_row[1], ckpt_row[2]
            if busy != 0 or (log_frames >= 0 and checkpointed != log_frames):
                raise RuntimeError(f"Incomplete WAL checkpoint on staged DB: {ckpt_row}")
        rows = con.execute("PRAGMA integrity_check").fetchall()
        if rows != [("ok",)]:
            raise RuntimeError(f"Staged SQLite failed integrity_check: {rows[:5]}")
    finally:
        con.close()

    staged_wal.unlink(missing_ok=True)
    staged_shm.unlink(missing_ok=True)


def stage_and_checkpoint_sqlite(src_db: Path, dst_db: Path, max_attempts: int = 5) -> None:
    """Safely snapshot an active WAL SQLite DB via Online Backup API (with safe fallback) to dst_db."""
    src_db = Path(src_db)
    dst_db = Path(dst_db)
    if not src_db.is_file():
        raise FileNotFoundError(f"SQLite source not found: {src_db}")

    with tempfile.TemporaryDirectory(prefix="agy_stage_") as td:
        staged_db = Path(td) / "staged.db"
        try:
            _stage_sqlite_via_online_backup(src_db, staged_db)
        except sqlite3.OperationalError:
            staged_db.unlink(missing_ok=True)
            _stage_sqlite_via_file_copy_fallback(src_db, staged_db, max_attempts=max_attempts)

        dst_db.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staged_db), str(dst_db))


def _row_to_json_dict(columns: list[str], row: tuple) -> dict:
    out: dict = {}
    for col, val in zip(columns, row):
        if isinstance(val, (bytes, bytearray)):
            out[f"{col}_b64"] = base64.b64encode(bytes(val)).decode("ascii")
        else:
            out[col] = val
    return out


def _extract_summary_rows(
    staged_sum_db: Path,
    conversation_ids: list[str],
    primary_cid: str | None = None,
) -> dict:
    """Extract only rows belonging to conversation_ids; never leak dangling unpackaged child links."""
    con = sqlite3.connect(f"file:{staged_sum_db.as_posix()}?mode=ro", uri=True)
    id_set = set(conversation_ids)
    try:
        sum_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_summaries)").fetchall()]
        placeholders = ",".join("?" for _ in conversation_ids)
        sum_rows_raw = con.execute(
            f"SELECT * FROM conversation_summaries WHERE conversation_id IN ({placeholders})",
            conversation_ids,
        ).fetchall()
        summaries = [_row_to_json_dict(sum_cols, r) for r in sum_rows_raw]

        par_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_parents)").fetchall()]
        par_rows_raw = con.execute(
            f"SELECT * FROM conversation_parents WHERE conversation_id IN ({placeholders})",
            conversation_ids,
        ).fetchall()
        parents = []
        for r in par_rows_raw:
            d = _row_to_json_dict(par_cols, r)
            child_id = str(d.get("conversation_id") or "")
            parent_id = str(d.get("parent_id") or "")
            # Keep link if child is packaged AND (parent is packaged or child is the primary session itself).
            if child_id in id_set and (parent_id in id_set or (primary_cid and child_id == primary_cid)):
                parents.append(d)

        fts_cols = [r[1] for r in con.execute("PRAGMA table_info(conversations_fts)").fetchall()]
        fts_rows_raw = con.execute(
            f"SELECT * FROM conversations_fts WHERE conversation_id IN ({placeholders})",
            conversation_ids,
        ).fetchall()
        fts_rows = [_row_to_json_dict(fts_cols, r) for r in fts_rows_raw]
    finally:
        con.close()

    return {
        "conversation_summaries": summaries,
        "conversation_parents": parents,
        "conversations_fts": fts_rows,
    }


def _discover_descendant_subagents_bfs(staged_sum_db: Path, root_cid: str) -> list[str]:
    """Recursively discover all descendant subagent conversation IDs via BFS (cycle-safe)."""
    con = sqlite3.connect(f"file:{staged_sum_db.as_posix()}?mode=ro", uri=True)
    discovered: list[str] = []
    seen = {root_cid}
    queue = deque([root_cid])
    try:
        while queue:
            curr = queue.popleft()
            rows = con.execute(
                "SELECT conversation_id FROM conversation_parents WHERE parent_id = ?",
                (curr,),
            ).fetchall()
            for (child_cid,) in rows:
                if child_cid and child_cid not in seen:
                    seen.add(child_cid)
                    discovered.append(child_cid)
                    queue.append(child_cid)
    finally:
        con.close()
    return discovered


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _collect_brain_tree(
    src_brain_dir: Path,
    dst_brain_dir: Path,
    include_media: bool,
) -> list[str]:
    """Copy brain/<cid> files without following symlinks/reparse points, skipping oversized media."""
    skipped: list[str] = []
    if not src_brain_dir.is_dir() or src_brain_dir.is_symlink():
        return skipped
    for root_str, dirnames, filenames in os.walk(src_brain_dir, followlinks=False):
        root_path = Path(root_str)
        # Prune symlinked subdirectories
        dirnames[:] = sorted(d for d in dirnames if not (root_path / d).is_symlink())
        for fname in sorted(filenames):
            src_file = root_path / fname
            if src_file.is_symlink() or not src_file.is_file():
                continue
            rel = src_file.relative_to(src_brain_dir).as_posix()
            if (
                not include_media
                and src_file.suffix.lower() in MEDIA_SKIP_EXTENSIONS
                and src_file.stat().st_size > MEDIA_SKIP_MAX_BYTES
            ):
                skipped.append(rel)
                continue
            dst_file = dst_brain_dir / src_file.relative_to(src_brain_dir)
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
    return skipped


def _read_steps_count_from_conv_db(conv_db: Path, immutable: bool = False) -> int:
    if not conv_db.is_file():
        return 0
    uri = f"file:{conv_db.as_posix()}?immutable=1" if immutable else f"file:{conv_db.as_posix()}?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        has_steps = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='steps'"
        ).fetchone()
        if not has_steps:
            return 0
        row = con.execute("SELECT COUNT(*) FROM steps").fetchone()
        return int(row[0]) if row and row[0] is not None else 0
    except sqlite3.Error:
        return 0
    finally:
        con.close()


def export_session_with_info(
    antigravity_dir: Path,
    plugin_data_dir: Path,
    conversation_id: str,
    project_slug: str,
    include_media: bool = False,
    include_subagents: bool = False,
) -> dict:
    """Hot-export one Antigravity conversation into a v2 streaming encrypted bundle, returning full metadata."""
    antigravity_dir = Path(antigravity_dir)
    plugin_data_dir = Path(plugin_data_dir)
    cid = _validate_identifier(conversation_id, "conversation_id")
    project = _validate_project_slug(project_slug)

    cfg = _load_local_config(plugin_data_dir)
    key_path = plugin_data_dir / "secret.key"
    if not key_path.is_file():
        raise FileNotFoundError(f"Missing secret key at {key_path}")

    device_id = _validate_identifier(str(cfg["deviceId"]), "deviceId")
    shared_dir = Path(cfg["sharedDir"])

    src_conv_db = antigravity_dir / "conversations" / f"{cid}.db"
    src_sum_db = antigravity_dir / "conversation_summaries.db"
    if not src_conv_db.is_file():
        raise FileNotFoundError(f"Conversation database not found: {src_conv_db}")
    if not src_sum_db.is_file():
        raise FileNotFoundError(f"Summaries database not found: {src_sum_db}")

    with tempfile.TemporaryDirectory(prefix="agy_export_") as td:
        tmp_root = Path(td)
        bundle_dir = tmp_root / "bundle"
        bundle_dir.mkdir()

        staged_conv_db = bundle_dir / "conversation.db"
        stage_and_checkpoint_sqlite(src_conv_db, staged_conv_db)
        staged_sum_db = tmp_root / "staged_summaries.db"
        stage_and_checkpoint_sqlite(src_sum_db, staged_sum_db)

        subagent_skipped: dict[str, list[str]] = {}
        packaged_subagents: list[str] = []
        if include_subagents:
            for sub_cid in _discover_descendant_subagents_bfs(staged_sum_db, cid):
                sub_db = antigravity_dir / "conversations" / f"{sub_cid}.db"
                if sub_db.is_file():
                    stage_and_checkpoint_sqlite(sub_db, bundle_dir / "subagents" / f"{sub_cid}.db")
                    packaged_subagents.append(sub_cid)
                    sub_skipped = _collect_brain_tree(
                        antigravity_dir / "brain" / sub_cid,
                        bundle_dir / "subagents_brain" / sub_cid,
                        include_media=include_media,
                    )
                    if sub_skipped:
                        subagent_skipped[sub_cid] = sub_skipped
                    sub_ann = antigravity_dir / "annotations" / f"{sub_cid}.pbtxt"
                    if sub_ann.is_file():
                        dst_sub_ann = bundle_dir / "subagents_annotations" / f"{sub_cid}.pbtxt"
                        dst_sub_ann.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(sub_ann, dst_sub_ann)

        # Extract summary rows ONLY for primary cid + actually packaged subagents (zero ghost rows!)
        packaged_ids = [cid, *packaged_subagents]
        summary_rows = _extract_summary_rows(staged_sum_db, packaged_ids, primary_cid=cid)
        primary_rows = [
            r for r in summary_rows["conversation_summaries"] if r.get("conversation_id") == cid
        ]
        if not primary_rows:
            raise ValueError(f"Conversation {cid} not found in conversation_summaries.db")
        primary_row = primary_rows[0]

        (bundle_dir / "summary_rows.json").write_text(
            json.dumps(summary_rows, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        skipped_media = _collect_brain_tree(
            antigravity_dir / "brain" / cid,
            bundle_dir / "brain",
            include_media=include_media,
        )

        src_ann = antigravity_dir / "annotations" / f"{cid}.pbtxt"
        has_annotations = False
        if src_ann.is_file():
            shutil.copy2(src_ann, bundle_dir / "annotations.pbtxt")
            has_annotations = True

        src_workspace_uris: list[str] = []
        try:
            parsed_uris = json.loads(primary_row.get("workspace_uris") or "[]")
            if isinstance(parsed_uris, list):
                src_workspace_uris = [str(u) for u in parsed_uris if u]
        except json.JSONDecodeError:
            pass

        title = str(primary_row.get("title") or "")
        summary_step_count = int(primary_row.get("step_count") or 0)
        db_step_count = _read_steps_count_from_conv_db(staged_conv_db, immutable=True)
        effective_step_count = max(summary_step_count, db_step_count)
        last_modified_time = str(primary_row.get("last_modified_time") or "")

        file_hashes: dict[str, str] = {}
        for fpath in sorted(bundle_dir.rglob("*")):
            if fpath.is_file():
                rel = fpath.relative_to(bundle_dir).as_posix()
                file_hashes[rel] = _sha256_file(fpath)

        now_utc = datetime.now(timezone.utc)
        created_at = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        stamp_local = datetime.now().strftime("%Y%m%d-%H%M%S")

        manifest = {
            "version": 2,
            "conversationId": cid,
            "title": title,
            "stepCount": effective_step_count,
            "lastModifiedTime": last_modified_time,
            "projectSlug": project,
            "deviceId": device_id,
            "exportedAt": created_at,
            "srcProjectId": str(primary_row.get("project_id") or ""),
            "srcWorkspaceUris": src_workspace_uris,
            "srcUserHome": str(Path.home()),
            "hasAnnotations": has_annotations,
            "includeMedia": bool(include_media),
            "skippedMedia": skipped_media,
            "subagents": packaged_subagents,
            "subagentSkippedMedia": subagent_skipped,
            "files": file_hashes,
        }
        (bundle_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        zip_path = tmp_root / "session_bundle.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fpath in sorted(bundle_dir.rglob("*")):
                if fpath.is_file():
                    zf.write(fpath, arcname=fpath.relative_to(bundle_dir).as_posix())

        out_dir = shared_dir / "sessions" / project
        out_dir.mkdir(parents=True, exist_ok=True)
        # Opaque random tag avoids leaking any part of conversation UUID in Z:\ filenames
        opaque_tag = secrets.token_hex(4)
        base_name = f"{device_id}__{stamp_local}__{opaque_tag}"
        enc_path = out_dir / f"{base_name}.session.enc"
        counter = 2
        while enc_path.exists():
            enc_path = out_dir / f"{base_name}-{counter:02d}.session.enc"
            counter += 1

        meta_payload = {
            "conversationId": cid,
            "title": title,
            "stepCount": effective_step_count,
            "lastModifiedTime": last_modified_time,
            "exportedAt": created_at,
            "subagentsCount": len(packaged_subagents),
        }

        _run_crypto_helper(
            [
                "encrypt",
                "--key-file",
                str(key_path),
                "--in",
                str(zip_path),
                "--out",
                str(enc_path),
                "--project",
                project,
                "--device",
                device_id,
                "--created-at",
                created_at,
                "--meta-json",
                json.dumps(meta_payload, ensure_ascii=False),
            ]
        )

        return {
            "status": "ok",
            "encryptedBundle": str(enc_path),
            "sizeBytes": enc_path.stat().st_size,
            "project": project,
            "conversationId": cid,
            "title": title,
            "stepCount": effective_step_count,
            "skippedMedia": skipped_media,
            "subagents": packaged_subagents,
            "subagentSkippedMedia": subagent_skipped,
        }


def export_session(
    antigravity_dir: Path,
    plugin_data_dir: Path,
    conversation_id: str,
    project_slug: str,
    include_media: bool = False,
    include_subagents: bool = False,
) -> Path:
    """Hot-export a single Antigravity conversation into an encrypted bundle in sharedDir."""
    info = export_session_with_info(
        antigravity_dir,
        plugin_data_dir,
        conversation_id,
        project_slug,
        include_media=include_media,
        include_subagents=include_subagents,
    )
    return Path(info["encryptedBundle"])


def _read_bundle_header(enc_file: Path) -> dict | None:
    """Read ONLY the small header of a v2 bundle (<=64 KiB) or parse a bounded v1 JSON envelope."""
    try:
        file_size = enc_file.stat().st_size
        with enc_file.open("rb") as fh:
            prefix = fh.read(9)
            if len(prefix) >= 9 and prefix[:5] == V2_MAGIC:
                (header_len,) = struct.unpack(">I", prefix[5:9])
                if header_len < 2 or header_len > MAX_V2_HEADER_BYTES:
                    return None
                if 9 + header_len + 16 > file_size:
                    return None
                header_bytes = fh.read(header_len)
                if len(header_bytes) != header_len:
                    return None
                hdr = json.loads(header_bytes.decode("utf-8"))
                if not isinstance(hdr, dict):
                    return None
                return {
                    "formatVersion": int(hdr.get("v") or 2),
                    "deviceId": str(hdr.get("deviceId") or ""),
                    "createdAt": str(hdr.get("createdAt") or ""),
                    "project": str(hdr.get("project") or ""),
                    "hasMeta": bool(hdr.get("meta")),
                }

        # Legacy v1 JSON envelope fallback (bounded size to prevent LAN OOM DoS)
        if file_size > MAX_V1_LIST_BYTES:
            return None
        env = json.loads(enc_file.read_text(encoding="utf-8"))
        if not isinstance(env, dict) or env.get("v") != 1:
            return None
        return {
            "formatVersion": 1,
            "deviceId": str(env.get("deviceId") or ""),
            "createdAt": str(env.get("createdAt") or ""),
            "project": str(env.get("project") or ""),
            "hasMeta": False,
        }
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def list_remote_sessions(
    plugin_data_dir: Path,
    project_slug: str,
    decrypt_meta: bool = False,
    conv_id: str | None = None,
) -> list[dict]:
    """List encrypted session bundles in sharedDir using bounded header-only reads."""
    plugin_data_dir = Path(plugin_data_dir)
    project = _validate_project_slug(project_slug)
    cfg = _load_local_config(plugin_data_dir)
    sessions_dir = Path(cfg["sharedDir"]) / "sessions" / project
    if not sessions_dir.is_dir():
        return []

    need_meta = bool(decrypt_meta or conv_id)
    key_path = plugin_data_dir / "secret.key"
    if need_meta and not key_path.is_file():
        raise FileNotFoundError(f"Missing secret key at {key_path} for metadata decryption")

    target_cid = _validate_identifier(conv_id, "conv_id") if conv_id else None
    items: list[dict] = []
    for enc_file in sorted(sessions_dir.glob("*.session.enc")):
        hdr = _read_bundle_header(enc_file)
        if hdr is None:
            continue
        item: dict = {
            "filename": enc_file.name,
            "path": str(enc_file),
            "formatVersion": hdr["formatVersion"],
            "deviceId": hdr["deviceId"],
            "createdAt": hdr["createdAt"],
            "project": hdr["project"],
            "sizeBytes": enc_file.stat().st_size,
        }
        if need_meta and hdr["formatVersion"] == 2 and hdr.get("hasMeta"):
            try:
                raw_meta = _run_crypto_helper(
                    [
                        "decrypt-meta",
                        "--key-file",
                        str(key_path),
                        "--in",
                        str(enc_file),
                        "--expected-project",
                        project,
                    ]
                )
                meta = json.loads(raw_meta) if raw_meta else {}
                if isinstance(meta, dict):
                    item["conversationId"] = meta.get("conversationId")
                    item["title"] = meta.get("title")
                    item["stepCount"] = meta.get("stepCount")
                    item["lastModifiedTime"] = meta.get("lastModifiedTime")
                    item["subagentsCount"] = meta.get("subagentsCount")
            except (RuntimeError, json.JSONDecodeError):
                item["metaError"] = "unable_to_decrypt_meta"

        if target_cid and item.get("conversationId") != target_cid:
            continue
        items.append(item)

    items.sort(key=lambda x: (x["createdAt"], x["filename"]), reverse=True)
    return items


def _default_process_lister() -> list[tuple[str, str, str]]:
    """Return running processes as (image_name, pid, executable_path) tuples."""
    if os.name == "nt":
        # Prefer CIM query so we can verify executable path for language_server* processes
        try:
            ps_cmd = (
                "Get-CimInstance Win32_Process | "
                "Where-Object { $_.Name -ieq 'Antigravity.exe' -or $_.Name -ilike 'language_server*' } | "
                "Select-Object Name,ProcessId,ExecutablePath | ConvertTo-Csv -NoTypeInformation"
            )
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=8,
            )
            if proc.returncode == 0:
                rows: list[tuple[str, str, str]] = []
                reader = csv.reader(proc.stdout.splitlines())
                header = next(reader, None)
                if header:
                    for row in reader:
                        if len(row) >= 2 and row[0].strip():
                            exe = row[2].strip() if len(row) >= 3 else ""
                            rows.append((row[0].strip(), row[1].strip(), exe))
                    return rows
        except (OSError, subprocess.TimeoutExpired):
            pass

    proc = subprocess.run(
        ["tasklist", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        errors="replace",
        check=True,
    )
    rows = []
    for row in csv.reader(proc.stdout.splitlines()):
        if len(row) >= 2 and row[0].strip():
            rows.append((row[0].strip(), row[1].strip(), ""))
    return rows


def _is_antigravity_process(image_name: str, exe_path: str = "") -> bool:
    low = image_name.strip().lower()
    if low == "antigravity.exe":
        return True
    if low.startswith("language_server"):
        path_low = exe_path.strip().lower()
        if not path_low:
            # Unknown executable path: fail closed conservatively
            return True
        return ("antigravity" in path_low) or (".gemini" in path_low)
    return False


def _find_running_antigravity(process_lister=None) -> list[str]:
    lister = process_lister or _default_process_lister
    hits: list[str] = []
    for item in lister():
        exe_path = ""
        if isinstance(item, (tuple, list)):
            name = str(item[0])
            pid = str(item[1]) if len(item) > 1 else ""
            exe_path = str(item[2]) if len(item) > 2 else ""
        else:
            raw = str(item).strip()
            if ":" in raw:
                name, pid = raw.split(":", 1)
            else:
                name, pid = raw, ""
        if _is_antigravity_process(name, exe_path):
            hits.append(f"{name} (PID {pid})" if pid else name)
    return hits


def check_antigravity_stopped(process_lister=None) -> None:
    """Refuse to proceed if Antigravity.exe or its language_server is still running."""
    hits = _find_running_antigravity(process_lister=process_lister)
    if hits:
        raise RuntimeError(
            "Antigravity is still running ("
            + ", ".join(hits)
            + "). Close Antigravity completely (including system tray) before import/rollback."
        )


def _uri_basename(uri: str) -> str:
    decoded = unquote(uri.strip()).rstrip("/\\")
    return decoded.split("/")[-1].split("\\")[-1]


def _normalize_workspace_cmp(uri: str) -> str:
    decoded = unquote(uri.strip()).replace("\\", "/").rstrip("/")
    return decoded.lower()


def resolve_target_project(
    config_dir: Path,
    project_slug: str,
    target_project_id: str | None = None,
    target_workspace_uri: str | None = None,
) -> tuple[str, str]:
    """Resolve (dst_project_id, dst_workspace_uri) from <config_dir>/projects/*.json."""
    config_dir = Path(config_dir)
    projects_dir = config_dir / "projects"
    if not projects_dir.is_dir():
        raise FileNotFoundError(
            f"Antigravity projects directory not found: {projects_dir}. "
            f"Open your '{project_slug}' folder once in Antigravity, then close Antigravity and retry."
        )

    all_projects: list[tuple[str, list[str]]] = []
    for proj_file in sorted(projects_dir.glob("*.json")):
        try:
            data = json.loads(proj_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        pid = str(data.get("id") or proj_file.stem).strip()
        resources = (data.get("projectResources") or {}).get("resources") or []
        if not isinstance(resources, list):
            continue
        uris = [
            str(res.get("folderUri") or res.get("uri") or "").strip()
            for res in resources
            if isinstance(res, dict) and str(res.get("folderUri") or res.get("uri") or "").strip()
        ]
        if uris:
            all_projects.append((pid, uris))

    if target_project_id:
        wanted_pid = target_project_id.strip().lower()
        for pid, uris in all_projects:
            if pid.lower() == wanted_pid:
                if target_workspace_uri:
                    wanted_ws = _normalize_workspace_cmp(target_workspace_uri)
                    for u in uris:
                        if _normalize_workspace_cmp(u) == wanted_ws:
                            return pid, u
                return pid, uris[0]
        raise FileNotFoundError(f"Target project_id '{target_project_id}' not found in {projects_dir}")

    if target_workspace_uri:
        wanted_ws = _normalize_workspace_cmp(target_workspace_uri)
        ws_matches = []
        for pid, uris in all_projects:
            for u in uris:
                if _normalize_workspace_cmp(u) == wanted_ws:
                    ws_matches.append((pid, u))
                    break
        if len(ws_matches) == 1:
            return ws_matches[0]
        if len(ws_matches) > 1:
            details = ", ".join(f"{pid} ({uri})" for pid, uri in ws_matches)
            raise RuntimeError(f"Multiple Antigravity projects match workspace '{target_workspace_uri}': {details}")
        raise FileNotFoundError(
            f"No Antigravity project registered for workspace '{target_workspace_uri}' in {projects_dir}"
        )

    matches: list[tuple[str, str]] = []
    target_lower = project_slug.strip().lower()
    for pid, uris in all_projects:
        for uri in uris:
            if _uri_basename(uri).lower() == target_lower:
                matches.append((pid, uri))
                break

    if not matches:
        raise FileNotFoundError(
            f"No Antigravity project registered for folder '{project_slug}' in {projects_dir}. "
            f"Please open the '{project_slug}' directory once in Antigravity on this machine, "
            f"then exit Antigravity completely and re-run import."
        )
    if len(matches) > 1:
        details = ", ".join(f"{pid} ({uri})" for pid, uri in matches)
        raise RuntimeError(
            f"Multiple Antigravity projects match folder '{project_slug}': {details}. "
            f"Pass --project-id or --workspace to disambiguate."
        )
    return matches[0]


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise RuntimeError(f"Zip archive exceeds max member limit ({MAX_ZIP_MEMBERS})")
        total_uncompressed = 0
        for info in infos:
            member_path = (dest_resolved / info.filename).resolve()
            if member_path != dest_resolved and dest_resolved not in member_path.parents:
                raise RuntimeError(f"Unsafe path in archive: {info.filename}")
            # Reject symlink mode bits inside zip archives
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise RuntimeError(f"Symlink member forbidden in archive: {info.filename}")
            total_uncompressed += max(0, int(info.file_size))
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                raise RuntimeError(
                    f"Zip archive uncompressed size exceeds safety cap ({MAX_ZIP_UNCOMPRESSED_BYTES} bytes)"
                )
        zf.extractall(dest_resolved)


def _select_remote_bundle(
    plugin_data_dir: Path,
    project_slug: str,
    local_device_id: str,
    conv_id: str | None = None,
    allow_self: bool = False,
) -> Path:
    sessions = list_remote_sessions(
        plugin_data_dir,
        project_slug,
        decrypt_meta=bool(conv_id),
        conv_id=conv_id,
    )
    if not sessions:
        hint = f" matching conv_id={conv_id}" if conv_id else ""
        raise FileNotFoundError(f"No encrypted session bundles found for project '{project_slug}'{hint}")
    peer_sessions = [s for s in sessions if s["deviceId"] and s["deviceId"] != local_device_id]
    if peer_sessions:
        return Path(peer_sessions[0]["path"])
    if allow_self:
        return Path(sessions[0]["path"])
    raise FileNotFoundError(
        f"No peer-device encrypted bundle found for project '{project_slug}' "
        f"(only local device '{local_device_id}' bundles exist). "
        f"Pass --file <path> or --allow-self to intentionally re-import your own export."
    )


def _remap_all_uris_and_pid(
    raw_bytes: bytes,
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> bytes:
    if not raw_bytes:
        return raw_bytes
    return pb_remap.remap_raw_summary_multi(raw_bytes, src_pid, dst_pid, src_uris, dst_uri)


def _remap_conversation_db_metadata(
    db_path: Path,
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> None:
    con = sqlite3.connect(str(db_path))
    try:
        has_table = con.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='trajectory_metadata_blob'"
        ).fetchone()
        if not has_table:
            return
        rows = con.execute("SELECT id, data FROM trajectory_metadata_blob").fetchall()
        for row_id, blob in rows:
            if isinstance(blob, (bytes, bytearray)) and blob:
                remapped = _remap_all_uris_and_pid(bytes(blob), src_pid, dst_pid, src_uris, dst_uri)
                if remapped != bytes(blob):
                    con.execute(
                        "UPDATE trajectory_metadata_blob SET data = ? WHERE id = ?",
                        (remapped, row_id),
                    )
        con.commit()
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        con.close()


def _json_dict_to_db_values(row_dict: dict, columns: list[str]) -> list:
    values = []
    for col in columns:
        b64_key = f"{col}_b64"
        if b64_key in row_dict:
            values.append(base64.b64decode(row_dict[b64_key]))
        else:
            values.append(row_dict.get(col))
    return values


def _upsert_summaries_db(
    sum_db_path: Path,
    summary_rows: dict,
    target_ids: list[str],
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> dict[str, bytes]:
    """Upsert validated target_ids summary/parent/FTS rows into conversation_summaries.db."""
    target_set = set(target_ids)
    con = sqlite3.connect(str(sum_db_path))
    remapped_raw_map: dict[str, bytes] = {}
    try:
        con.execute("PRAGMA busy_timeout=5000")
        con.execute("BEGIN EXCLUSIVE")
        sum_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_summaries)").fetchall()]

        for row in summary_rows.get("conversation_summaries", []):
            cid = str(row.get("conversation_id") or "")
            if cid not in target_set:
                continue
            updated = dict(row)
            updated["project_id"] = dst_pid
            updated["workspace_uris"] = json.dumps([dst_uri])

            # Normalize active-turn RUNNING status to IDLE so cold startup sees clean idle state
            if str(updated.get("status") or "") == "CASCADE_RUN_STATUS_RUNNING":
                updated["status"] = "CASCADE_RUN_STATUS_IDLE"
                updated["not_fully_idle"] = 0

            raw_b64 = updated.get("raw_summary_b64")
            if isinstance(raw_b64, str) and raw_b64:
                raw_bytes = base64.b64decode(raw_b64)
                remapped_raw = _remap_all_uris_and_pid(raw_bytes, src_pid, dst_pid, src_uris, dst_uri)
                remapped_raw = pb_remap.normalize_raw_summary_idle(remapped_raw)
                updated["raw_summary_b64"] = base64.b64encode(remapped_raw).decode("ascii")
                remapped_raw_map[cid] = remapped_raw
            else:
                remapped_raw_map[cid] = b""

            insert_cols = [c for c in sum_cols if c in updated or f"{c}_b64" in updated]
            if not insert_cols:
                raise RuntimeError("No matching columns found for conversation_summaries upsert")
            vals = _json_dict_to_db_values(updated, insert_cols)
            col_sql = ", ".join(f"`{c}`" for c in insert_cols)
            q_sql = ", ".join("?" for _ in insert_cols)
            con.execute(
                f"INSERT OR REPLACE INTO conversation_summaries ({col_sql}) VALUES ({q_sql})",
                vals,
            )

        par_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_parents)").fetchall()]
        if par_cols and target_ids:
            placeholders = ",".join("?" for _ in target_ids)
            con.execute(
                f"DELETE FROM conversation_parents WHERE conversation_id IN ({placeholders})",
                target_ids,
            )
            for prow in summary_rows.get("conversation_parents", []):
                if str(prow.get("conversation_id") or "") not in target_set:
                    continue
                p_cols = [c for c in par_cols if c in prow]
                if p_cols:
                    p_sql = ", ".join(f"`{c}`" for c in p_cols)
                    pq_sql = ", ".join("?" for _ in p_cols)
                    con.execute(
                        f"INSERT OR REPLACE INTO conversation_parents ({p_sql}) VALUES ({pq_sql})",
                        [prow[c] for c in p_cols],
                    )

        fts_cols = [r[1] for r in con.execute("PRAGMA table_info(conversations_fts)").fetchall()]
        if fts_cols and target_ids:
            placeholders = ",".join("?" for _ in target_ids)
            con.execute(
                f"DELETE FROM conversations_fts WHERE conversation_id IN ({placeholders})",
                target_ids,
            )
            for frow in summary_rows.get("conversations_fts", []):
                if str(frow.get("conversation_id") or "") not in target_set:
                    continue
                updated_f = dict(frow)
                for text_col in ("workspace", "project"):
                    if isinstance(updated_f.get(text_col), str) and updated_f[text_col]:
                        updated_f[text_col] = pb_remap.remap_text(
                            updated_f[text_col], src_pid, dst_pid, src_uris, dst_uri
                        )
                f_cols = [c for c in fts_cols if c in updated_f or f"{c}_b64" in updated_f]
                if f_cols:
                    f_sql = ", ".join(f"`{c}`" for c in f_cols)
                    fq_sql = ", ".join("?" for _ in f_cols)
                    con.execute(
                        f"INSERT INTO conversations_fts ({f_sql}) VALUES ({fq_sql})",
                        _json_dict_to_db_values(updated_f, f_cols),
                    )

        con.commit()
        ckpt = con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if ckpt and len(ckpt) >= 3 and ckpt[0] != 0:
            raise RuntimeError(f"Summaries DB WAL checkpoint busy after upsert: {ckpt}")
    finally:
        con.close()
    return remapped_raw_map


def _parse_iso_timestamp(ts: str) -> datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    normalized = raw.replace(" ", "T")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    # Truncate fractional seconds > 6 digits (e.g. Go/C# 7-digit ticks) for Python <3.11 / strict parsing
    normalized = re.sub(r"(\.\d{6})\d+", r"\1", normalized)
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _check_monotonicity_guard(
    antigravity_dir: Path,
    cid: str,
    incoming_conv_db: Path,
    incoming_summary_rows: dict,
    manifest: dict,
) -> None:
    """Refuse overwriting a newer or higher-step local conversation unless --force is passed."""
    local_sum_db = antigravity_dir / "conversation_summaries.db"
    local_conv_db = antigravity_dir / "conversations" / f"{cid}.db"

    local_sum_steps = 0
    local_mtime_str = ""
    if local_sum_db.is_file():
        con = sqlite3.connect(f"file:{local_sum_db.as_posix()}?mode=ro", uri=True)
        try:
            row = con.execute(
                "SELECT step_count, last_modified_time FROM conversation_summaries WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            if row:
                local_sum_steps = int(row[0] or 0)
                local_mtime_str = str(row[1] or "")
        finally:
            con.close()

    local_db_steps = _read_steps_count_from_conv_db(local_conv_db)
    local_steps = max(local_sum_steps, local_db_steps)
    if local_steps == 0 and not local_mtime_str and not local_conv_db.is_file():
        return  # Fresh import of a conversation not yet on this machine

    in_primary = next(
        (r for r in incoming_summary_rows.get("conversation_summaries", []) if r.get("conversation_id") == cid),
        {},
    )
    in_sum_steps = int(in_primary.get("step_count") or manifest.get("stepCount") or 0)
    in_db_steps = _read_steps_count_from_conv_db(incoming_conv_db)
    in_steps = max(in_sum_steps, in_db_steps)
    in_mtime_str = str(in_primary.get("last_modified_time") or manifest.get("lastModifiedTime") or "")

    if local_steps > in_steps:
        raise RuntimeError(
            f"Refusing downgrade overwrite for conversation {cid}: local has {local_steps} steps "
            f"(modified {local_mtime_str or 'unknown'}) vs incoming bundle {in_steps} steps "
            f"(modified {in_mtime_str or 'unknown'}). Export your newer local session first, "
            f"or pass --force to overwrite."
        )

    local_dt = _parse_iso_timestamp(local_mtime_str)
    in_dt = _parse_iso_timestamp(in_mtime_str)
    if local_dt and in_dt and local_dt > in_dt:
        raise RuntimeError(
            f"Refusing stale overwrite for conversation {cid}: local last_modified_time ({local_mtime_str}) "
            f"is newer than incoming bundle ({in_mtime_str}). Pass --force to overwrite."
        )


def _backup_sort_key(path: Path) -> tuple[str, int, str]:
    m = _BACKUP_NAME_RE.match(path.name)
    if m:
        return (m.group(1), int(m.group(2) or 1), path.name)
    return (path.name, 0, path.name)


def _create_pre_import_backup(
    antigravity_dir: Path,
    plugin_data_dir: Path,
    target_ids: list[str],
    primary_cid: str,
) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backups_root = plugin_data_dir / "backups"
    backups_root.mkdir(parents=True, exist_ok=True)
    backup_dir = backups_root / stamp
    counter = 2
    while backup_dir.exists():
        backup_dir = backups_root / f"{stamp}-{counter:02d}"
        counter += 1
    (backup_dir / "files").mkdir(parents=True)
    (backup_dir / "dirs").mkdir(parents=True)

    file_candidates = [
        "conversation_summaries.db",
        "conversation_summaries.db-wal",
        "conversation_summaries.db-shm",
        "agyhub_summaries_proto.pb",
    ]
    for cid in target_ids:
        file_candidates.extend(
            [
                f"conversations/{cid}.db",
                f"conversations/{cid}.db-wal",
                f"conversations/{cid}.db-shm",
                f"annotations/{cid}.pbtxt",
            ]
        )

    backed_up_files: list[str] = []
    backed_up_dirs: list[str] = []
    newly_created_targets: list[str] = []

    for rel in file_candidates:
        src = antigravity_dir / rel
        if src.is_file():
            dst = backup_dir / "files" / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            backed_up_files.append(rel)
        elif not rel.endswith(("-wal", "-shm")):
            newly_created_targets.append(rel)

    for cid in target_ids:
        rel_dir = f"brain/{cid}"
        src_dir = antigravity_dir / rel_dir
        if src_dir.is_dir():
            shutil.copytree(src_dir, backup_dir / "dirs" / rel_dir)
            backed_up_dirs.append(rel_dir)
        else:
            newly_created_targets.append(rel_dir)

    # Capture per-targetId row & hub snapshots so scoped rollback preserves later unrelated sessions
    sum_db_path = antigravity_dir / "conversation_summaries.db"
    prior_summary_rows = (
        _extract_summary_rows(sum_db_path, target_ids, primary_cid=primary_cid)
        if sum_db_path.is_file()
        else {"conversation_summaries": [], "conversation_parents": [], "conversations_fts": []}
    )
    hub_pb_path = antigravity_dir / "agyhub_summaries_proto.pb"
    hub_bytes = hub_pb_path.read_bytes() if hub_pb_path.is_file() else b""
    prior_hub_entries: dict[str, str | None] = {}
    for cid in target_ids:
        raw_entry = pb_remap.get_hub_summary_pb(hub_bytes, cid) if hub_bytes else None
        prior_hub_entries[cid] = base64.b64encode(raw_entry).decode("ascii") if raw_entry is not None else None

    manifest = {
        "version": 2,
        "createdAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "conversationId": primary_cid,
        "targetIds": target_ids,
        "backedUpFiles": backed_up_files,
        "backedUpDirs": backed_up_dirs,
        "newlyCreatedTargets": newly_created_targets,
        "watchedSidecars": [
            "conversation_summaries.db-wal",
            "conversation_summaries.db-shm",
            *[f"conversations/{cid}.db-wal" for cid in target_ids],
            *[f"conversations/{cid}.db-shm" for cid in target_ids],
        ],
        "priorSummaryRows": prior_summary_rows,
        "priorHubEntriesB64": prior_hub_entries,
        "postImportSummariesSha256": None,
        "postImportHubSha256": None,
    }
    _write_text_atomic(
        backup_dir / "backup_manifest.json",
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
    )
    return backup_dir


def _record_post_import_hashes(antigravity_dir: Path, backup_dir: Path) -> None:
    manifest_path = backup_dir / "backup_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sum_db = antigravity_dir / "conversation_summaries.db"
    hub_pb = antigravity_dir / "agyhub_summaries_proto.pb"
    manifest["postImportSummariesSha256"] = _sha256_file(sum_db) if sum_db.is_file() else None
    manifest["postImportHubSha256"] = _sha256_file(hub_pb) if hub_pb.is_file() else None
    _write_text_atomic(manifest_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")


def _restore_scoped_global_indexes(antigravity_dir: Path, manifest: dict) -> None:
    """Revert ONLY targetIds in conversation_summaries.db and agyhub_summaries_proto.pb."""
    target_ids = list(manifest.get("targetIds") or [])
    prior_rows = manifest.get("priorSummaryRows") or {}
    prior_hub = manifest.get("priorHubEntriesB64") or {}

    sum_db_path = antigravity_dir / "conversation_summaries.db"
    if sum_db_path.is_file() and target_ids:
        con = sqlite3.connect(str(sum_db_path))
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("BEGIN EXCLUSIVE")
            placeholders = ",".join("?" for _ in target_ids)

            sum_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_summaries)").fetchall()]
            con.execute(f"DELETE FROM conversation_summaries WHERE conversation_id IN ({placeholders})", target_ids)
            for row in prior_rows.get("conversation_summaries", []):
                cols = [c for c in sum_cols if c in row or f"{c}_b64" in row]
                if cols:
                    col_sql = ", ".join(f"`{c}`" for c in cols)
                    q_sql = ", ".join("?" for _ in cols)
                    con.execute(
                        f"INSERT OR REPLACE INTO conversation_summaries ({col_sql}) VALUES ({q_sql})",
                        _json_dict_to_db_values(row, cols),
                    )

            par_cols = [r[1] for r in con.execute("PRAGMA table_info(conversation_parents)").fetchall()]
            if par_cols:
                con.execute(f"DELETE FROM conversation_parents WHERE conversation_id IN ({placeholders})", target_ids)
                for prow in prior_rows.get("conversation_parents", []):
                    cols = [c for c in par_cols if c in prow]
                    if cols:
                        col_sql = ", ".join(f"`{c}`" for c in cols)
                        q_sql = ", ".join("?" for _ in cols)
                        con.execute(
                            f"INSERT OR REPLACE INTO conversation_parents ({col_sql}) VALUES ({q_sql})",
                            [prow[c] for c in cols],
                        )

            fts_cols = [r[1] for r in con.execute("PRAGMA table_info(conversations_fts)").fetchall()]
            if fts_cols:
                con.execute(f"DELETE FROM conversations_fts WHERE conversation_id IN ({placeholders})", target_ids)
                for frow in prior_rows.get("conversations_fts", []):
                    cols = [c for c in fts_cols if c in frow or f"{c}_b64" in frow]
                    if cols:
                        col_sql = ", ".join(f"`{c}`" for c in cols)
                        q_sql = ", ".join("?" for _ in cols)
                        con.execute(
                            f"INSERT INTO conversations_fts ({col_sql}) VALUES ({q_sql})",
                            _json_dict_to_db_values(frow, cols),
                        )

            con.commit()
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            con.close()

    hub_pb_path = antigravity_dir / "agyhub_summaries_proto.pb"
    if hub_pb_path.is_file() and target_ids:
        hub_bytes = hub_pb_path.read_bytes()
        for cid in target_ids:
            prior_b64 = prior_hub.get(cid)
            if prior_b64 is None:
                hub_bytes = pb_remap.remove_hub_summary_pb(hub_bytes, cid)
            else:
                hub_bytes = pb_remap.upsert_hub_summaries_pb(hub_bytes, cid, base64.b64decode(prior_b64))
        _write_bytes_atomic(hub_pb_path, hub_bytes)


def _restore_backup_dir(
    antigravity_dir: Path,
    backup_dir: Path,
    force_full_index_restore: bool = False,
) -> str:
    """Restore pre-import snapshot; automatically uses scoped index rollback if global index changed since import."""
    manifest = json.loads((backup_dir / "backup_manifest.json").read_text(encoding="utf-8"))
    backed_set = set(manifest.get("backedUpFiles", []))

    global_index_files = {
        "conversation_summaries.db",
        "conversation_summaries.db-wal",
        "conversation_summaries.db-shm",
        "agyhub_summaries_proto.pb",
    }

    # Detect whether global indexes were modified after import (e.g. user opened Antigravity & created new chats)
    post_sum_sha = manifest.get("postImportSummariesSha256")
    post_hub_sha = manifest.get("postImportHubSha256")
    live_sum = antigravity_dir / "conversation_summaries.db"
    live_hub = antigravity_dir / "agyhub_summaries_proto.pb"
    live_sum_sha = _sha256_file(live_sum) if live_sum.is_file() else None
    live_hub_sha = _sha256_file(live_hub) if live_hub.is_file() else None

    index_drifted = bool(
        (post_sum_sha is not None and live_sum_sha != post_sum_sha)
        or (post_hub_sha is not None and live_hub_sha != post_hub_sha)
    )
    use_scoped_index = index_drifted and not force_full_index_restore and ("priorSummaryRows" in manifest)

    for rel in manifest.get("newlyCreatedTargets", []):
        if use_scoped_index and rel in global_index_files:
            continue
        target = antigravity_dir / rel
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()

    for rel in manifest.get("watchedSidecars", []):
        if use_scoped_index and rel in global_index_files:
            continue
        if rel not in backed_set:
            sidecar = antigravity_dir / rel
            if sidecar.exists():
                sidecar.unlink()

    for rel in manifest.get("backedUpFiles", []):
        if use_scoped_index and rel in global_index_files:
            continue
        src = backup_dir / "files" / rel
        dst = antigravity_dir / rel
        _copy_file_atomic(src, dst)

    for rel_dir in manifest.get("backedUpDirs", []):
        src_dir = backup_dir / "dirs" / rel_dir
        dst_dir = antigravity_dir / rel_dir
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        dst_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_dir, dst_dir)

    if use_scoped_index:
        _restore_scoped_global_indexes(antigravity_dir, manifest)
        return "scoped"
    return "full"


def _create_pre_rollback_safety_snapshot(antigravity_dir: Path, plugin_data_dir: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    snap_dir = plugin_data_dir / "backups" / "_pre_rollback" / f"{stamp}-{secrets.token_hex(2)}"
    snap_dir.mkdir(parents=True, exist_ok=True)
    for rel in (
        "conversation_summaries.db",
        "conversation_summaries.db-wal",
        "conversation_summaries.db-shm",
        "agyhub_summaries_proto.pb",
    ):
        src = antigravity_dir / rel
        if src.is_file():
            shutil.copy2(src, snap_dir / rel)
    return snap_dir


def rollback_backup(
    antigravity_dir: Path,
    plugin_data_dir: Path,
    backup_name: str = "latest",
    force_full_index_restore: bool = False,
    process_lister=None,
) -> Path:
    """Restore pre-import snapshot safely (scoped if index drifted after import) after verifying Antigravity stopped."""
    antigravity_dir = Path(antigravity_dir)
    plugin_data_dir = Path(plugin_data_dir)
    check_antigravity_stopped(process_lister=process_lister)

    backups_root = plugin_data_dir / "backups"
    if not backups_root.is_dir():
        raise FileNotFoundError(f"No backups directory found at {backups_root}")

    if backup_name == "latest":
        candidates = sorted(
            [
                p
                for p in backups_root.iterdir()
                if p.is_dir() and not p.name.startswith("_") and (p / "backup_manifest.json").is_file()
            ],
            key=_backup_sort_key,
            reverse=True,
        )
        if not candidates:
            raise FileNotFoundError(f"No backups found in {backups_root}")
        backup_dir = candidates[0]
    else:
        safe_name = _validate_identifier(backup_name, "backup_name")
        backup_dir = backups_root / safe_name
        if not (backup_dir / "backup_manifest.json").is_file():
            raise FileNotFoundError(f"Backup '{safe_name}' not found at {backup_dir}")

    _create_pre_rollback_safety_snapshot(antigravity_dir, plugin_data_dir)
    _restore_backup_dir(
        antigravity_dir,
        backup_dir,
        force_full_index_restore=force_full_index_restore,
    )
    return backup_dir


def prune_storage(
    plugin_data_dir: Path,
    project_slug: str | None = None,
    keep_backups: int = DEFAULT_KEEP_BACKUPS,
    keep_remote: int = DEFAULT_KEEP_REMOTE,
) -> dict:
    """Enforce retention caps on local backups/ and (optionally) remote Z:\\sessions\\<project>."""
    plugin_data_dir = Path(plugin_data_dir)
    deleted_backups = 0
    deleted_remote = 0

    backups_root = plugin_data_dir / "backups"
    if backups_root.is_dir() and keep_backups >= 0:
        backup_dirs = sorted(
            [
                p
                for p in backups_root.iterdir()
                if p.is_dir() and not p.name.startswith("_") and (p / "backup_manifest.json").is_file()
            ],
            key=_backup_sort_key,
            reverse=True,
        )
        for old_dir in backup_dirs[keep_backups:]:
            shutil.rmtree(old_dir, ignore_errors=True)
            deleted_backups += 1

        pre_rb_root = backups_root / "_pre_rollback"
        if pre_rb_root.is_dir():
            pre_dirs = sorted([p for p in pre_rb_root.iterdir() if p.is_dir()], key=lambda p: p.name, reverse=True)
            for old_pre in pre_dirs[max(keep_backups, 5) :]:
                shutil.rmtree(old_pre, ignore_errors=True)

    if project_slug and keep_remote >= 0:
        cfg = _load_local_config(plugin_data_dir)
        project = _validate_project_slug(project_slug)
        sessions_dir = Path(cfg["sharedDir"]) / "sessions" / project
        if sessions_dir.is_dir():
            by_device: dict[str, list[Path]] = {}
            for enc_file in sessions_dir.glob("*.session.enc"):
                prefix = enc_file.name.split("__", 1)[0]
                by_device.setdefault(prefix, []).append(enc_file)
            for _, files in by_device.items():
                files_sorted = sorted(files, key=lambda p: p.name, reverse=True)
                for old_enc in files_sorted[keep_remote:]:
                    try:
                        old_enc.unlink()
                        deleted_remote += 1
                    except OSError:
                        pass

    return {
        "status": "ok",
        "deletedBackups": deleted_backups,
        "deletedRemoteBundles": deleted_remote,
    }


def _replace_brain_dir_clean(
    src_brain: Path,
    dst_brain: Path,
    skipped_media: list[str],
) -> None:
    """Cleanly replace brain/<cid> via staging swap while preserving locally existing skippedMedia files."""
    dst_brain.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = dst_brain.parent / f".{dst_brain.name}.stage.{os.getpid()}.{secrets.token_hex(4)}"
    old_dir = dst_brain.parent / f".{dst_brain.name}.old.{os.getpid()}.{secrets.token_hex(4)}"
    stage_dir.mkdir(parents=True, exist_ok=True)
    try:
        if src_brain.is_dir():
            for f in src_brain.rglob("*"):
                if f.is_file() and not f.is_symlink():
                    out_f = stage_dir / f.relative_to(src_brain)
                    out_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(f, out_f)
        # Preserve any local oversized media that export deliberately skipped
        if dst_brain.is_dir():
            for rel in skipped_media:
                rel_path = Path(rel)
                if rel_path.is_absolute() or ".." in rel_path.parts:
                    continue
                local_media = dst_brain / rel_path
                dst_media = stage_dir / rel_path
                if local_media.is_file() and not dst_media.exists():
                    dst_media.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(local_media, dst_media)

        had_old = dst_brain.exists()
        if had_old:
            _replace_with_retry(dst_brain, old_dir)
        try:
            _replace_with_retry(stage_dir, dst_brain)
        except Exception:
            if had_old and old_dir.exists() and not dst_brain.exists():
                _replace_with_retry(old_dir, dst_brain)
            raise
        if had_old and old_dir.exists():
            shutil.rmtree(old_dir, ignore_errors=True)
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def import_session(
    antigravity_dir: Path,
    config_dir: Path,
    plugin_data_dir: Path,
    project_slug: str,
    enc_file: Path | None = None,
    conv_id: str | None = None,
    target_project_id: str | None = None,
    target_workspace_uri: str | None = None,
    force: bool = False,
    allow_self: bool = False,
    keep_backups: int = DEFAULT_KEEP_BACKUPS,
    process_lister=None,
) -> dict:
    """Safely cold-import an encrypted session bundle into Machine B after interlock, guards & backup."""
    antigravity_dir = Path(antigravity_dir)
    config_dir = Path(config_dir)
    plugin_data_dir = Path(plugin_data_dir)
    project = _validate_project_slug(project_slug)

    check_antigravity_stopped(process_lister=process_lister)
    cfg = _load_local_config(plugin_data_dir)
    key_path = plugin_data_dir / "secret.key"
    if not key_path.is_file():
        raise FileNotFoundError(f"Missing secret key at {key_path}")

    dst_project_id, dst_workspace_uri = resolve_target_project(
        config_dir,
        project,
        target_project_id=target_project_id,
        target_workspace_uri=target_workspace_uri,
    )
    local_device_id = str(cfg.get("deviceId") or "")
    chosen_enc = (
        Path(enc_file)
        if enc_file is not None
        else _select_remote_bundle(
            plugin_data_dir,
            project,
            local_device_id,
            conv_id=conv_id,
            allow_self=allow_self,
        )
    )
    if not chosen_enc.is_file():
        raise FileNotFoundError(f"Encrypted bundle not found: {chosen_enc}")

    bundle_header = _read_bundle_header(chosen_enc)

    with tempfile.TemporaryDirectory(prefix="agy_import_") as td:
        tmp_root = Path(td)
        dec_zip = tmp_root / "decrypted.zip"
        extract_dir = tmp_root / "extracted"
        extract_dir.mkdir()

        _run_crypto_helper(
            [
                "decrypt",
                "--key-file",
                str(key_path),
                "--in",
                str(chosen_enc),
                "--out",
                str(dec_zip),
                "--expected-project",
                project,
            ]
        )

        _safe_extract_zip(dec_zip, extract_dir)
        manifest_path = extract_dir / "manifest.json"
        summary_path = extract_dir / "summary_rows.json"
        conv_db_src = extract_dir / "conversation.db"
        if not manifest_path.is_file() or not summary_path.is_file() or not conv_db_src.is_file():
            raise RuntimeError("Decrypted bundle is missing manifest.json, summary_rows.json, or conversation.db")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if int(manifest.get("version") or 0) not in (1, 2):
            raise RuntimeError(f"Unsupported manifest version: {manifest.get('version')!r}")
        if str(manifest.get("projectSlug") or "") != project:
            raise RuntimeError(
                f"Manifest projectSlug mismatch: {manifest.get('projectSlug')!r} != {project!r}"
            )
        if bundle_header:
            if bundle_header["deviceId"] and str(manifest.get("deviceId") or "") != bundle_header["deviceId"]:
                raise RuntimeError("Envelope deviceId does not match decrypted manifest deviceId")
            if (
                bundle_header["formatVersion"] == 2
                and bundle_header["createdAt"]
                and str(manifest.get("exportedAt") or "") != bundle_header["createdAt"]
            ):
                raise RuntimeError("Envelope createdAt does not match decrypted manifest exportedAt")

        cid = _validate_identifier(str(manifest.get("conversationId") or ""), "conversationId")
        if conv_id and cid != _validate_identifier(conv_id, "conv_id"):
            raise RuntimeError(f"Bundle conversationId {cid} does not match requested --conv-id {conv_id}")

        declared_files = manifest.get("files") or {}
        extract_resolved = extract_dir.resolve()
        for rel, expected_sha in declared_files.items():
            target = (extract_dir / rel).resolve()
            if extract_resolved not in target.parents or not target.is_file():
                raise RuntimeError(f"Missing or invalid file listed in manifest: {rel}")
            if _sha256_file(target) != expected_sha:
                raise RuntimeError(f"SHA-256 mismatch for {rel}")

        # Reject any extra unlisted files inside the decrypted archive
        allowed_rels = set(declared_files.keys()) | {"manifest.json"}
        for extracted_file in extract_dir.rglob("*"):
            if extracted_file.is_file():
                rel = extracted_file.relative_to(extract_dir).as_posix()
                if rel not in allowed_rels:
                    raise RuntimeError(f"Unexpected unlisted file in archive: {rel}")

        _check_sqlite_integrity(conv_db_src, label="Imported conversation.db")

        summary_rows = json.loads(summary_path.read_text(encoding="utf-8"))
        subagents = [
            _validate_identifier(str(s), "subagent_id")
            for s in (manifest.get("subagents") or [])
        ]
        for sub_cid in subagents:
            sub_db_file = extract_dir / "subagents" / f"{sub_cid}.db"
            if not sub_db_file.is_file():
                raise RuntimeError(f"Manifest declared subagent {sub_cid} but database file is missing")
            _check_sqlite_integrity(sub_db_file, label=f"Imported subagent {sub_cid}.db")

        target_ids = [cid, *subagents]
        src_pid = str(manifest.get("srcProjectId") or "")
        src_uris = [str(u) for u in (manifest.get("srcWorkspaceUris") or []) if u]

        sum_db_dst = antigravity_dir / "conversation_summaries.db"
        if not sum_db_dst.is_file():
            raise FileNotFoundError(
                f"Target conversation_summaries.db not found at {sum_db_dst}. "
                f"Open '{project}' once in Antigravity on this machine first."
            )

        if not force:
            _check_monotonicity_guard(antigravity_dir, cid, conv_db_src, summary_rows, manifest)

        # Second process interlock check immediately before mutating local Antigravity files (closes TOCTOU)
        check_antigravity_stopped(process_lister=process_lister)

        backup_dir = _create_pre_import_backup(antigravity_dir, plugin_data_dir, target_ids, cid)
        try:
            def _install_session_files(
                session_cid: str,
                src_db_file: Path,
                src_brain: Path,
                src_ann_file: Path,
                skipped_media_list: list[str],
                expect_annotations: bool,
            ) -> None:
                dst_db = antigravity_dir / "conversations" / f"{session_cid}.db"
                dst_db.parent.mkdir(parents=True, exist_ok=True)
                Path(f"{dst_db}-wal").unlink(missing_ok=True)
                Path(f"{dst_db}-shm").unlink(missing_ok=True)
                # Remap on staged temp copy first, then atomically replace live DB
                remapped_tmp = tmp_root / f"remap_{session_cid}.db"
                shutil.copy2(src_db_file, remapped_tmp)
                _remap_conversation_db_metadata(
                    remapped_tmp, src_pid, dst_project_id, src_uris, dst_workspace_uri
                )
                _copy_file_atomic(remapped_tmp, dst_db)

                dst_brain = antigravity_dir / "brain" / session_cid
                _replace_brain_dir_clean(src_brain, dst_brain, skipped_media_list)

                dst_ann = antigravity_dir / "annotations" / f"{session_cid}.pbtxt"
                if src_ann_file.is_file():
                    _copy_file_atomic(src_ann_file, dst_ann)
                elif not expect_annotations and dst_ann.exists():
                    dst_ann.unlink()

            _install_session_files(
                cid,
                conv_db_src,
                extract_dir / "brain",
                extract_dir / "annotations.pbtxt",
                list(manifest.get("skippedMedia") or []),
                bool(manifest.get("hasAnnotations")),
            )

            sub_skipped_map = manifest.get("subagentSkippedMedia") or {}
            for sub_cid in subagents:
                sub_db_file = extract_dir / "subagents" / f"{sub_cid}.db"
                sub_ann_file = extract_dir / "subagents_annotations" / f"{sub_cid}.pbtxt"
                _install_session_files(
                    sub_cid,
                    sub_db_file,
                    extract_dir / "subagents_brain" / sub_cid,
                    sub_ann_file,
                    list(sub_skipped_map.get(sub_cid) or []),
                    sub_ann_file.is_file(),
                )

            remapped_raw_map = _upsert_summaries_db(
                sum_db_dst,
                summary_rows,
                target_ids,
                src_pid,
                dst_project_id,
                src_uris,
                dst_workspace_uri,
            )

            hub_pb_path = antigravity_dir / "agyhub_summaries_proto.pb"
            hub_bytes = hub_pb_path.read_bytes() if hub_pb_path.is_file() else b""
            for t_cid, remapped_raw in remapped_raw_map.items():
                if remapped_raw:
                    hub_bytes = pb_remap.upsert_hub_summaries_pb(hub_bytes, t_cid, remapped_raw)
            _write_bytes_atomic(hub_pb_path, hub_bytes)
        except Exception:
            _restore_backup_dir(antigravity_dir, backup_dir, force_full_index_restore=True)
            raise

        _record_post_import_hashes(antigravity_dir, backup_dir)
        if keep_backups > 0:
            prune_storage(plugin_data_dir, project_slug=None, keep_backups=keep_backups, keep_remote=-1)

        return {
            "status": "ok",
            "conversationId": cid,
            "title": manifest.get("title", ""),
            "stepCount": manifest.get("stepCount", 0),
            "projectSlug": project,
            "dstProjectId": dst_project_id,
            "dstWorkspaceUri": dst_workspace_uri,
            "backupDir": str(backup_dir),
            "importedFrom": str(chosen_enc),
            "skippedMedia": manifest.get("skippedMedia", []),
        }


def doctor(
    antigravity_dir: Path,
    config_dir: Path,
    plugin_data_dir: Path,
    project_slug: str | None = None,
    target_project_id: str | None = None,
    target_workspace_uri: str | None = None,
    process_lister=None,
) -> dict:
    """Verify local runtime, key/config state, shared directory reachability, and target project registration."""
    antigravity_dir = Path(antigravity_dir)
    config_dir = Path(config_dir)
    plugin_data_dir = Path(plugin_data_dir)

    node_version = None
    node_error = None
    try:
        node_proc = subprocess.run(["node", "--version"], capture_output=True, text=True)
        if node_proc.returncode == 0:
            node_version = node_proc.stdout.strip()
        else:
            node_error = node_proc.stderr.strip() or f"exit code {node_proc.returncode}"
    except FileNotFoundError:
        node_error = "Node.js ('node') not found on PATH. Install Node.js 16+ (e.g. `winget install OpenJS.NodeJS.LTS`)."

    running_procs: list[str] = []
    process_error = None
    try:
        running_procs = _find_running_antigravity(process_lister=process_lister)
    except OSError as exc:
        process_error = str(exc)

    checks: dict = {
        "pythonVersion": sys.version.split()[0],
        "sqliteVersion": sqlite3.sqlite_version,
        "nodeVersion": node_version,
        "cryptoHelperExists": CRYPTO_HELPER.is_file(),
        "localConfigExists": (plugin_data_dir / "local-config.json").is_file(),
        "secretKeyValid": False,
        "sharedDirReachable": False,
        "antigravitySummariesDbExists": (antigravity_dir / "conversation_summaries.db").is_file(),
        "antigravityHubPbExists": (antigravity_dir / "agyhub_summaries_proto.pb").is_file(),
        "targetProjectRegistered": False,
        "targetProject": None,
        "runningAntigravityProcesses": running_procs,
    }
    if node_error:
        checks["nodeError"] = node_error
    if process_error:
        checks["processCheckError"] = process_error

    key_path = plugin_data_dir / "secret.key"
    if key_path.is_file():
        try:
            key_val = key_path.read_text(encoding="utf-8").strip()
            checks["secretKeyValid"] = bool(_HEX64_RE.match(key_val))
        except OSError:
            checks["secretKeyValid"] = False

    resolved_project = project_slug
    if checks["localConfigExists"]:
        try:
            cfg = json.loads((plugin_data_dir / "local-config.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            checks["localConfigError"] = str(exc)
            cfg = {}
        checks["deviceId"] = cfg.get("deviceId")
        checks["sharedDir"] = cfg.get("sharedDir")
        resolved_project = resolved_project or cfg.get("defaultProject")
        shared_raw = cfg.get("sharedDir")
        if shared_raw:
            shared_path = Path(shared_raw)
            if shared_path.is_dir():
                probe = shared_path / f".doctor_probe_{os.getpid()}_{secrets.token_hex(3)}"
                try:
                    probe.write_text("ok", encoding="utf-8")
                    checks["sharedDirReachable"] = True
                except OSError:
                    checks["sharedDirReachable"] = False
                finally:
                    probe.unlink(missing_ok=True)

    if resolved_project or target_project_id or target_workspace_uri:
        try:
            pid, uri = resolve_target_project(
                config_dir,
                resolved_project or "",
                target_project_id=target_project_id,
                target_workspace_uri=target_workspace_uri,
            )
            checks["targetProjectRegistered"] = True
            checks["targetProject"] = {"slug": resolved_project, "projectId": pid, "workspaceUri": uri}
        except (FileNotFoundError, RuntimeError) as exc:
            checks["targetProject"] = {"slug": resolved_project, "error": str(exc)}

    checks["readyForExport"] = bool(
        checks["nodeVersion"]
        and checks["cryptoHelperExists"]
        and checks["localConfigExists"]
        and checks["secretKeyValid"]
        and checks["sharedDirReachable"]
        and checks["antigravitySummariesDbExists"]
    )
    checks["readyForImport"] = bool(
        checks["readyForExport"]
        and checks["targetProjectRegistered"]
        and not checks["runningAntigravityProcesses"]
        and not process_error
    )
    return checks


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="transfer.py",
        description="Antigravity LAN encrypted session transfer (Route X)",
    )
    parser.add_argument("--antigravity-dir", type=Path, default=DEFAULT_ANTIGRAVITY_DIR)
    parser.add_argument("--config-dir", type=Path, default=DEFAULT_CONFIG_DIR)
    parser.add_argument("--plugin-data-dir", type=Path, default=DEFAULT_PLUGIN_DATA_DIR)
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Initialize device config and local secret key")
    p_init.add_argument("--device", required=True)
    p_init.add_argument("--shared-dir", type=Path, required=True)
    p_init.add_argument("--project", required=True)
    p_init.add_argument("--key", default=None, help="Deprecated: pass via --key-stdin or --key-prompt instead")
    p_init.add_argument("--key-stdin", action="store_true", help="Read 64-char hex secret key from stdin")
    p_init.add_argument("--key-prompt", action="store_true", help="Prompt interactively (no echo) for secret key")
    p_init.add_argument("--show-key", action="store_true", help="Include plaintext keyHex in stdout output")

    p_list = sub.add_parser("list", help="List encrypted session bundles for a project (header-only fast scan)")
    p_list.add_argument("--project", default=None)
    p_list.add_argument("--decrypt-meta", action="store_true", help="Decrypt encrypted title/convId/stepCount header")
    p_list.add_argument("--conv-id", default=None, help="Filter bundles matching a specific conversation ID")

    p_exp = sub.add_parser("export", help="Hot-export one conversation into a v2 streaming encrypted bundle")
    p_exp.add_argument("--conv-id", required=True)
    p_exp.add_argument("--project", default=None)
    p_exp.add_argument("--include-media", action="store_true")
    p_exp.add_argument("--include-subagents", action="store_true")

    p_imp = sub.add_parser("import", help="Cold-import an encrypted session bundle (requires Antigravity closed)")
    p_imp.add_argument("--project", default=None)
    p_imp.add_argument("--file", type=Path, default=None)
    p_imp.add_argument("--conv-id", default=None, help="Select latest peer bundle for a specific conversation ID")
    p_imp.add_argument("--project-id", default=None, help="Explicit destination Antigravity project UUID")
    p_imp.add_argument("--workspace", default=None, help="Explicit destination workspace URI")
    p_imp.add_argument("--force", action="store_true", help="Override downgrade/stale monotonicity protection")
    p_imp.add_argument("--allow-self", action="store_true", help="Allow auto-selecting a bundle exported by this device")
    p_imp.add_argument("--keep-backups", type=int, default=DEFAULT_KEEP_BACKUPS)

    p_rb = sub.add_parser("rollback", help="Restore local Antigravity state from pre-import backup")
    p_rb.add_argument("--name", default="latest")
    p_rb.add_argument("--latest", action="store_true", help="Restore most recent backup (default)")
    p_rb.add_argument(
        "--force-full-index-restore",
        action="store_true",
        help="Force full global index restore even if other conversations changed since import",
    )

    p_prune = sub.add_parser("prune", help="Prune old local backups and remote encrypted bundles")
    p_prune.add_argument("--project", default=None)
    p_prune.add_argument("--keep-backups", type=int, default=DEFAULT_KEEP_BACKUPS)
    p_prune.add_argument("--keep-remote", type=int, default=DEFAULT_KEEP_REMOTE)

    p_doc = sub.add_parser("doctor", help="Check runtime, key, shared dir, and project registration")
    p_doc.add_argument("--project", default=None)
    p_doc.add_argument("--project-id", default=None)
    p_doc.add_argument("--workspace", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "init":
        key_val = args.key
        if args.key_stdin:
            key_val = sys.stdin.read().strip()
        elif args.key_prompt:
            key_val = getpass.getpass("Enter 64-char hex secret key: ").strip()
        elif args.key is not None:
            print(
                "Warning: passing --key on the command line may be saved in shell history. "
                "Prefer --key-stdin or --key-prompt.",
                file=sys.stderr,
            )

        res = init_config(
            args.plugin_data_dir,
            args.device,
            args.shared_dir,
            args.project,
            key_hex=key_val,
        )
        out = dict(res)
        should_show_key = bool(args.show_key or res.get("keyStatus") == "generated")
        if not should_show_key:
            out.pop("keyHex", None)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "rollback":
        backup_target = "latest" if args.latest else args.name
        restored = rollback_backup(
            args.antigravity_dir,
            args.plugin_data_dir,
            backup_name=backup_target,
            force_full_index_restore=args.force_full_index_restore,
        )
        print(json.dumps({"status": "ok", "restoredFrom": str(restored)}, indent=2, ensure_ascii=False))
        return 0

    if args.command == "doctor":
        report = doctor(
            args.antigravity_dir,
            args.config_dir,
            args.plugin_data_dir,
            project_slug=args.project,
            target_project_id=args.project_id,
            target_workspace_uri=args.workspace,
        )
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    if args.command == "prune":
        project = args.project
        if not project and (args.plugin_data_dir / "local-config.json").is_file():
            project = _load_local_config(args.plugin_data_dir).get("defaultProject")
        res = prune_storage(
            args.plugin_data_dir,
            project_slug=project,
            keep_backups=args.keep_backups,
            keep_remote=args.keep_remote,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    cfg = _load_local_config(args.plugin_data_dir)
    project = args.project or cfg.get("defaultProject")
    if not project:
        raise ValueError("Missing --project and no defaultProject configured")

    if args.command == "list":
        rows = list_remote_sessions(
            args.plugin_data_dir,
            project,
            decrypt_meta=args.decrypt_meta,
            conv_id=args.conv_id,
        )
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0

    if args.command == "export":
        info = export_session_with_info(
            args.antigravity_dir,
            args.plugin_data_dir,
            args.conv_id,
            project,
            include_media=args.include_media,
            include_subagents=args.include_subagents,
        )
        print(json.dumps(info, indent=2, ensure_ascii=False))
        return 0

    if args.command == "import":
        res = import_session(
            args.antigravity_dir,
            args.config_dir,
            args.plugin_data_dir,
            project,
            enc_file=args.file,
            conv_id=args.conv_id,
            target_project_id=args.project_id,
            target_workspace_uri=args.workspace,
            force=args.force,
            allow_self=args.allow_self,
            keep_backups=args.keep_backups,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
