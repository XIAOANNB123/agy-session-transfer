import base64
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import pb_remap
import transfer

HELPER = SCRIPTS_DIR / "crypto_helper.mjs"

CONVERSATION_SUMMARIES_DDL = """
CREATE TABLE `conversation_summaries` (
    `conversation_id` text,
    `title` text NOT NULL DEFAULT "",
    `preview` text NOT NULL DEFAULT "",
    `step_count` integer NOT NULL DEFAULT 0,
    `last_modified_time` datetime NOT NULL,
    `workspace_uris` text NOT NULL,
    `status` text NOT NULL DEFAULT "",
    `source` text NOT NULL DEFAULT "",
    `project_id` text NOT NULL DEFAULT "",
    `agent_name` text NOT NULL DEFAULT "",
    `parent_conversation_id` text NOT NULL DEFAULT "",
    `nesting_depth` integer NOT NULL DEFAULT 0,
    `battle_id` text NOT NULL DEFAULT "",
    `winning_conversation_id` text NOT NULL DEFAULT "",
    `not_fully_idle` numeric NOT NULL DEFAULT false,
    `killed` numeric NOT NULL DEFAULT false,
    `last_user_input_time` datetime NOT NULL,
    `last_user_input_step_index` integer NOT NULL DEFAULT -1,
    `app_data_dir` text NOT NULL DEFAULT "",
    `raw_summary` blob,
    `group_id` text NOT NULL DEFAULT "",
    PRIMARY KEY (`conversation_id`)
);
CREATE VIRTUAL TABLE conversations_fts USING fts5(
    conversation_id UNINDEXED,
    chunk_index UNINDEXED,
    chunk_first_step UNINDEXED,
    chunk_last_step UNINDEXED,
    last_modified_time UNINDEXED,
    step_count UNINDEXED,
    last_step_created_at UNINDEXED,
    archived UNINDEXED,
    user_step_byte_offsets UNINDEXED,
    agent_step_byte_offsets UNINDEXED,
    title,
    workspace,
    project,
    user_body,
    agent_body,
    tokenize = 'unicode61 remove_diacritics 2',
    prefix = '1 2 3'
);
CREATE TABLE conversation_parents (
    conversation_id TEXT PRIMARY KEY,
    parent_id TEXT NOT NULL
) WITHOUT ROWID;
"""


def _build_raw_summary(title: str, pid: str, uri_enc: str, uri_dec: str) -> bytes:
    ws = pb_remap.encode_field_bytes(1, uri_dec.encode())
    f17 = (
        pb_remap.encode_field_bytes(1, ws)
        + pb_remap.encode_field_bytes(7, uri_enc.encode())
        + pb_remap.encode_field_bytes(18, pid.encode())
    )
    return (
        pb_remap.encode_field_bytes(1, title.encode())
        + pb_remap.encode_field_bytes(9, ws)
        + pb_remap.encode_field_bytes(17, f17)
    )


class TestExport(unittest.TestCase):
    def _create_fixture(self, root: Path, include_annotations: bool = False):
        agy_dir = root / "antigravity"
        plugin_data = root / "plugin_data"
        shared_dir = root / "shared"
        (agy_dir / "conversations").mkdir(parents=True)
        (agy_dir / "annotations").mkdir(parents=True)

        target_cid = "11111111-2222-3333-4444-555555555555"
        other_cid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        src_pid = "e0c2a95c-2ace-4569-8589-de906f12a1b2"
        src_uri_enc = "file:///d%3A/work/_sync_pilot"
        src_uri_dec = "file:///d:/work/_sync_pilot"

        # 1. Create target conversation DB in WAL mode and keep open uncheckpointed writer
        conv_db_path = agy_dir / "conversations" / f"{target_cid}.db"
        writer_con = sqlite3.connect(conv_db_path)
        writer_con.execute("PRAGMA journal_mode=WAL")
        writer_con.execute("PRAGMA wal_autocheckpoint=0")
        writer_con.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, content TEXT)")
        writer_con.execute("INSERT INTO steps (idx, content) VALUES (0, 'initial-turn')")
        writer_con.commit()
        writer_con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        # Write a second turn sitting strictly in -wal!
        writer_con.execute("INSERT INTO steps (idx, content) VALUES (1, 'uncheckpointed-wal-turn')")
        writer_con.commit()

        wal_file = Path(f"{conv_db_path}-wal")
        self.assertTrue(wal_file.exists() and wal_file.stat().st_size > 0)

        # 2. Create conversation_summaries.db with 2 conversations + child & grandchild links
        sum_db_path = agy_dir / "conversation_summaries.db"
        sum_con = sqlite3.connect(sum_db_path)
        sum_con.executescript(CONVERSATION_SUMMARIES_DDL)
        sum_con.execute("PRAGMA journal_mode=WAL")
        for cid, title in [(target_cid, "Target Pilot Chat"), (other_cid, "Other Private Chat")]:
            raw = _build_raw_summary(title, src_pid, src_uri_enc, src_uri_dec)
            sum_con.execute(
                """INSERT INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, ?, ?, 2, '2026-12-17T10:00:00Z', ?, 'CASCADE_RUN_STATUS_IDLE', 'user', ?, '', '', 0, '', '', 0, 0, '2026-12-17T10:00:00Z', 1, 'antigravity', ?, '')""",
                (cid, title, "preview", json.dumps([src_uri_enc]), src_pid, raw),
            )
            sum_con.execute(
                """INSERT INTO conversations_fts (
                    conversation_id, chunk_index, chunk_first_step, chunk_last_step,
                    last_modified_time, step_count, last_step_created_at, archived,
                    user_step_byte_offsets, agent_step_byte_offsets,
                    title, workspace, project, user_body, agent_body
                ) VALUES (?, 0, 0, 1, '2026-12-17T10:00:00Z', 2, '2026-12-17T10:00:00Z', 0, '', '', ?, ?, ?, 'hello', 'world')""",
                (cid, title, src_uri_enc, src_pid),
            )
        sum_con.execute("INSERT INTO conversation_parents VALUES (?, ?)", ("sub-" + target_cid, target_cid))
        sum_con.execute("INSERT INTO conversation_parents VALUES (?, ?)", ("sub-" + other_cid, other_cid))
        sum_con.commit()
        sum_con.close()

        # 3. Create brain/<target_cid>/ with small artifact + oversized big.mp4
        brain_dir = agy_dir / "brain" / target_cid
        (brain_dir / "nested").mkdir(parents=True)
        (brain_dir / "artifact.md").write_text("# Artifact\nsecret-wal-turn", encoding="utf-8")
        (brain_dir / "nested" / "sub.txt").write_text("nested content", encoding="utf-8")
        (brain_dir / "big.mp4").write_bytes(b"\x00" * (11 * 1024 * 1024))

        if include_annotations:
            (agy_dir / "annotations" / f"{target_cid}.pbtxt").write_text('note: "ok"\n', encoding="utf-8")

        return agy_dir, plugin_data, shared_dir, target_cid, other_cid, writer_con

    def test_hot_export_v2_wal_online_backup_no_dangling_parents_and_decrypt_meta(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agy_dir, plugin_data, shared_dir, target_cid, other_cid, writer_con = self._create_fixture(root)
            try:
                cfg = transfer.init_config(plugin_data, "desktop-a", shared_dir, "_sync_pilot")
                self.assertEqual(len(cfg["keyHex"]), 64)
                self.assertTrue((plugin_data / "local-config.json").exists())
                self.assertTrue((plugin_data / "secret.key").exists())

                enc_path = transfer.export_session(agy_dir, plugin_data, target_cid, "_sync_pilot", include_media=False)
                self.assertTrue(enc_path.exists())
                self.assertEqual(enc_path.parent, shared_dir / "sessions" / "_sync_pilot")
                # Filename must NOT leak conversation UUID prefix
                self.assertNotIn(target_cid[:8], enc_path.name)

                # v2 binary envelope must contain zero plaintext session data
                enc_bytes = enc_path.read_bytes()
                self.assertTrue(enc_bytes.startswith(b"AGYS2"))
                self.assertNotIn(target_cid.encode(), enc_bytes)
                self.assertNotIn(b"Target Pilot Chat", enc_bytes)
                self.assertNotIn(b"uncheckpointed-wal-turn", enc_bytes)

                # Fast header-only listing
                listed = transfer.list_remote_sessions(plugin_data, "_sync_pilot")
                self.assertEqual(len(listed), 1)
                self.assertEqual(listed[0]["deviceId"], "desktop-a")
                self.assertEqual(listed[0]["project"], "_sync_pilot")
                self.assertEqual(listed[0]["filename"], enc_path.name)
                self.assertEqual(listed[0]["formatVersion"], 2)

                # Local key meta inspection without downloading zip payload
                listed_meta = transfer.list_remote_sessions(plugin_data, "_sync_pilot", decrypt_meta=True)
                self.assertEqual(listed_meta[0]["conversationId"], target_cid)
                self.assertEqual(listed_meta[0]["title"], "Target Pilot Chat")
                self.assertEqual(listed_meta[0]["stepCount"], 2)

                # Decrypt and verify bundle contents
                dec_zip = root / "decrypted.zip"
                subprocess.run(
                    [
                        "node",
                        str(HELPER),
                        "decrypt",
                        "--key-file",
                        str(plugin_data / "secret.key"),
                        "--in",
                        str(enc_path),
                        "--out",
                        str(dec_zip),
                        "--expected-project",
                        "_sync_pilot",
                    ],
                    check=True,
                )

                extract_dir = root / "extracted"
                with zipfile.ZipFile(dec_zip, "r") as zf:
                    names = set(zf.namelist())
                    self.assertNotIn("conversation.db-wal", names)
                    self.assertNotIn("conversation.db-shm", names)
                    self.assertIn("conversation.db", names)
                    self.assertIn("summary_rows.json", names)
                    self.assertIn("manifest.json", names)
                    self.assertIn("brain/artifact.md", names)
                    self.assertIn("brain/nested/sub.txt", names)
                    self.assertNotIn("brain/big.mp4", names)
                    zf.extractall(extract_dir)

                manifest = json.loads((extract_dir / "manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(manifest["conversationId"], target_cid)
                self.assertEqual(manifest["skippedMedia"], ["big.mp4"])
                for rel, expected_sha in manifest["files"].items():
                    actual_sha = hashlib.sha256((extract_dir / rel).read_bytes()).hexdigest()
                    self.assertEqual(actual_sha, expected_sha)

                summary_rows = json.loads((extract_dir / "summary_rows.json").read_text(encoding="utf-8"))
                self.assertEqual(len(summary_rows["conversation_summaries"]), 1)
                self.assertEqual(summary_rows["conversation_summaries"][0]["conversation_id"], target_cid)
                self.assertNotIn(other_cid, json.dumps(summary_rows))
                # Default include_subagents=False MUST NOT leak dangling child links
                self.assertEqual(summary_rows["conversation_parents"], [])
                self.assertEqual(len(summary_rows["conversations_fts"]), 1)
                self.assertEqual(summary_rows["conversations_fts"][0]["conversation_id"], target_cid)
                raw_bytes = base64.b64decode(summary_rows["conversation_summaries"][0]["raw_summary_b64"])
                self.assertIn(b"Target Pilot Chat", raw_bytes)

                # Verify uncheckpointed WAL turn is in backed-up conversation.db
                chk_con = sqlite3.connect(extract_dir / "conversation.db")
                rows = chk_con.execute("SELECT idx, content FROM steps ORDER BY idx").fetchall()
                chk_con.close()
                self.assertEqual(rows, [(0, "initial-turn"), (1, "uncheckpointed-wal-turn")])
            finally:
                writer_con.close()

    def test_include_media_and_annotations_when_present(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agy_dir, plugin_data, shared_dir, target_cid, _, writer_con = self._create_fixture(
                root, include_annotations=True
            )
            try:
                transfer.init_config(plugin_data, "desktop-a", shared_dir, "_sync_pilot", key_hex="d" * 64)
                enc_path = transfer.export_session(agy_dir, plugin_data, target_cid, "_sync_pilot", include_media=True)
                dec_zip = root / "decrypted.zip"
                subprocess.run(
                    [
                        "node",
                        str(HELPER),
                        "decrypt",
                        "--key-file",
                        str(plugin_data / "secret.key"),
                        "--in",
                        str(enc_path),
                        "--out",
                        str(dec_zip),
                    ],
                    check=True,
                )
                with zipfile.ZipFile(dec_zip, "r") as zf:
                    names = set(zf.namelist())
                    self.assertIn("brain/big.mp4", names)
                    self.assertIn("annotations.pbtxt", names)
                    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                    self.assertEqual(manifest["skippedMedia"], [])
            finally:
                writer_con.close()

    def test_export_cli_reports_skipped_media_and_allows_cjk_spaces_project_slug(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agy_dir, plugin_data, shared_dir, target_cid, _, writer_con = self._create_fixture(root)
            try:
                cjk_slug = "我的 项目 2026"
                transfer.init_config(plugin_data, "desktop-a", shared_dir, cjk_slug, key_hex="a" * 64)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = transfer.main(
                        [
                            "--antigravity-dir",
                            str(agy_dir),
                            "--plugin-data-dir",
                            str(plugin_data),
                            "export",
                            "--conv-id",
                            target_cid,
                            "--project",
                            cjk_slug,
                        ]
                    )
                self.assertEqual(rc, 0)
                payload = json.loads(buf.getvalue())
                self.assertEqual(payload["status"], "ok")
                self.assertEqual(payload["project"], cjk_slug)
                self.assertEqual(payload["skippedMedia"], ["big.mp4"])
                self.assertEqual(payload["title"], "Target Pilot Chat")
                self.assertEqual(payload["stepCount"], 2)

                # Windows reserved device names & path separators must still be rejected
                for bad in ("CON", "nul", "a/b", "a\\b", "..", "foo:bar"):
                    with self.assertRaises(ValueError):
                        transfer._validate_project_slug(bad)
            finally:
                writer_con.close()

    def test_include_subagents_recursive_bfs_skips_missing_db_without_ghost_rows(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            agy_dir, plugin_data, shared_dir, target_cid, _, writer_con = self._create_fixture(root)
            try:
                child_cid = "22222222-2222-2222-2222-222222222222"
                grand_cid = "33333333-3333-3333-3333-333333333333"
                ghost_cid = "sub-" + target_cid  # exists in conversation_parents but has NO .db file

                src_pid = "e0c2a95c-2ace-4569-8589-de906f12a1b2"
                src_uri_enc = "file:///d%3A/work/_sync_pilot"
                src_uri_dec = "file:///d:/work/_sync_pilot"

                for cid in (child_cid, grand_cid):
                    c = sqlite3.connect(agy_dir / "conversations" / f"{cid}.db")
                    c.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, content TEXT)")
                    c.execute("INSERT INTO steps VALUES (0, ?)", (f"step-{cid}",))
                    c.commit()
                    c.close()

                scon = sqlite3.connect(agy_dir / "conversation_summaries.db")
                for cid, parent in [(child_cid, target_cid), (grand_cid, child_cid)]:
                    raw = _build_raw_summary(f"Sub {cid[:4]}", src_pid, src_uri_enc, src_uri_dec)
                    scon.execute(
                        """INSERT INTO conversation_summaries (
                            conversation_id, title, preview, step_count, last_modified_time,
                            workspace_uris, status, source, project_id, agent_name,
                            parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                            not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                            app_data_dir, raw_summary, group_id
                        ) VALUES (?, ?, '', 1, '2026-12-17T10:01:00Z', ?, 'CASCADE_RUN_STATUS_IDLE', 'subagent', ?, '', ?, 1, '', '', 0, 0, '2026-12-17T10:01:00Z', 0, 'antigravity', ?, '')""",
                        (cid, f"Sub {cid[:4]}", json.dumps([src_uri_enc]), src_pid, parent, raw),
                    )
                    scon.execute("INSERT INTO conversation_parents VALUES (?, ?)", (cid, parent))
                # Also put a summary row for ghost_cid (missing .db) to verify ghost filtering
                ghost_raw = _build_raw_summary("Ghost Sub", src_pid, src_uri_enc, src_uri_dec)
                scon.execute(
                    """INSERT INTO conversation_summaries (
                        conversation_id, title, preview, step_count, last_modified_time,
                        workspace_uris, status, source, project_id, agent_name,
                        parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                        not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                        app_data_dir, raw_summary, group_id
                    ) VALUES (?, 'Ghost Sub', '', 1, '2026-12-17T10:01:00Z', ?, 'CASCADE_RUN_STATUS_IDLE', 'subagent', ?, '', ?, 1, '', '', 0, 0, '2026-12-17T10:01:00Z', 0, 'antigravity', ?, '')""",
                    (ghost_cid, json.dumps([src_uri_enc]), src_pid, target_cid, ghost_raw),
                )
                scon.commit()
                scon.close()

                transfer.init_config(plugin_data, "desktop-a", shared_dir, "_sync_pilot", key_hex="b" * 64)
                enc_path = transfer.export_session(
                    agy_dir, plugin_data, target_cid, "_sync_pilot", include_subagents=True
                )
                dec_zip = root / "dec.zip"
                subprocess.run(
                    [
                        "node",
                        str(HELPER),
                        "decrypt",
                        "--key-file",
                        str(plugin_data / "secret.key"),
                        "--in",
                        str(enc_path),
                        "--out",
                        str(dec_zip),
                    ],
                    check=True,
                )
                with zipfile.ZipFile(dec_zip, "r") as zf:
                    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                    srows = json.loads(zf.read("summary_rows.json").decode("utf-8"))
                    self.assertEqual(set(manifest["subagents"]), {child_cid, grand_cid})
                    self.assertNotIn(ghost_cid, manifest["subagents"])
                    exported_cids = {r["conversation_id"] for r in srows["conversation_summaries"]}
                    self.assertEqual(exported_cids, {target_cid, child_cid, grand_cid})
                    parent_pairs = {(r["conversation_id"], r["parent_id"]) for r in srows["conversation_parents"]}
                    self.assertEqual(parent_pairs, {(child_cid, target_cid), (grand_cid, child_cid)})
            finally:
                writer_con.close()


if __name__ == "__main__":
    unittest.main()
