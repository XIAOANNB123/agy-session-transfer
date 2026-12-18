import hashlib
import io
import json
import sqlite3
import struct
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import pb_remap
import transfer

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


def _build_raw_summary(
    title: str,
    pid: str,
    uri_enc: str,
    uri_dec: str,
    running: bool = False,
) -> bytes:
    ws = pb_remap.encode_field_bytes(1, uri_dec.encode())
    f17 = (
        pb_remap.encode_field_bytes(1, ws)
        + pb_remap.encode_field_bytes(7, uri_enc.encode())
        + pb_remap.encode_field_bytes(18, pid.encode())
    )
    out = (
        pb_remap.encode_field_bytes(1, title.encode())
        + pb_remap.encode_field_varint(5, 2 if running else 1)
        + pb_remap.encode_field_bytes(9, ws)
        + pb_remap.encode_field_bytes(17, f17)
    )
    if running:
        out += pb_remap.encode_field_varint(21, 1) + pb_remap.encode_field_varint(26, 1)
    return out


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestImportRollback(unittest.TestCase):
    def _setup_machine_a_export(
        self,
        root: Path,
        shared_dir: Path,
        shared_key: str,
        *,
        target_cid: str = "11111111-2222-3333-4444-555555555555",
        title: str = "Pilot Test Session",
        step_count: int = 1,
        last_modified: str = "2026-12-17T10:00:00Z",
        running: bool = False,
        include_annotations: bool = True,
        big_media: bool = False,
    ):
        agy_a = root / "machine_a" / "antigravity"
        pdata_a = root / "machine_a" / "plugin_data"
        (agy_a / "conversations").mkdir(parents=True, exist_ok=True)
        (agy_a / "annotations").mkdir(parents=True, exist_ok=True)

        src_pid = "aaaa1111-1111-1111-1111-111111111111"
        src_uri_enc = "file:///d%3A/work/_sync_pilot"
        src_uri_dec = "file:///d:/work/_sync_pilot"

        # Machine A conversation DB including trajectory_metadata_blob
        cdb = agy_a / "conversations" / f"{target_cid}.db"
        c_con = sqlite3.connect(cdb)
        c_con.execute("PRAGMA journal_mode=WAL")
        c_con.execute("CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, content TEXT)")
        c_con.execute("DELETE FROM steps")
        for i in range(step_count):
            c_con.execute("INSERT INTO steps VALUES (?, ?)", (i, f"secret passphrase: ALPHA-7 step-{i}"))
        c_con.execute("CREATE TABLE IF NOT EXISTS trajectory_metadata_blob (id TEXT PRIMARY KEY, data BLOB)")
        ws = pb_remap.encode_field_bytes(1, src_uri_dec.encode())
        tmb = (
            pb_remap.encode_field_bytes(1, ws)
            + pb_remap.encode_field_bytes(7, src_uri_enc.encode())
            + pb_remap.encode_field_bytes(18, src_pid.encode())
        )
        c_con.execute("INSERT OR REPLACE INTO trajectory_metadata_blob VALUES ('main', ?)", (tmb,))
        c_con.commit()
        c_con.close()

        # Machine A conversation_summaries.db
        sdb = agy_a / "conversation_summaries.db"
        is_new_sdb = not sdb.exists()
        s_con = sqlite3.connect(sdb)
        if is_new_sdb:
            s_con.executescript(CONVERSATION_SUMMARIES_DDL)
        raw = _build_raw_summary(title, src_pid, src_uri_enc, src_uri_dec, running=running)
        status_str = "CASCADE_RUN_STATUS_RUNNING" if running else "CASCADE_RUN_STATUS_IDLE"
        nfi = 1 if running else 0
        s_con.execute(
            """INSERT OR REPLACE INTO conversation_summaries (
                conversation_id, title, preview, step_count, last_modified_time,
                workspace_uris, status, source, project_id, agent_name,
                parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                app_data_dir, raw_summary, group_id
            ) VALUES (?, ?, 'preview', ?, ?, ?, ?, 'user', ?, '', '', 0, '', '', ?, 0, ?, 0, 'antigravity', ?, '')""",
            (target_cid, title, step_count, last_modified, json.dumps([src_uri_enc]), status_str, src_pid, nfi, last_modified, raw),
        )
        s_con.execute("DELETE FROM conversations_fts WHERE conversation_id = ?", (target_cid,))
        s_con.execute(
            """INSERT INTO conversations_fts (
                conversation_id, chunk_index, chunk_first_step, chunk_last_step,
                last_modified_time, step_count, last_step_created_at, archived,
                user_step_byte_offsets, agent_step_byte_offsets,
                title, workspace, project, user_body, agent_body
            ) VALUES (?, 0, 0, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, 'ALPHA-7', 'ack')""",
            (
                target_cid,
                max(0, step_count - 1),
                last_modified,
                step_count,
                last_modified,
                b"\x00\x01\x02\x03",
                b"\x04\x05\x06\x07",
                title,
                src_uri_enc,
                src_pid,
            ),
        )
        s_con.commit()
        s_con.close()

        brain_dir = agy_a / "brain" / target_cid
        brain_dir.mkdir(parents=True, exist_ok=True)
        (brain_dir / "artifact.md").write_text("# Pilot Artifact\n", encoding="utf-8")
        if big_media:
            (brain_dir / "big.mp4").write_bytes(b"\x00" * (11 * 1024 * 1024))
        ann_path = agy_a / "annotations" / f"{target_cid}.pbtxt"
        if include_annotations:
            ann_path.write_text('note: "from-a"\n', encoding="utf-8")
        elif ann_path.exists():
            ann_path.unlink()

        transfer.init_config(pdata_a, "desktop-a", shared_dir, "_sync_pilot", key_hex=shared_key)
        enc_path = transfer.export_session(agy_a, pdata_a, target_cid, "_sync_pilot")
        return target_cid, src_pid, enc_path

    def _setup_machine_b(self, root: Path, shared_dir: Path, shared_key: str, target_cid: str):
        agy_b = root / "machine_b" / "antigravity"
        cfg_b = root / "machine_b" / "config"
        pdata_b = root / "machine_b" / "plugin_data"
        (agy_b / "conversations").mkdir(parents=True)
        (agy_b / "annotations").mkdir(parents=True)
        (cfg_b / "projects").mkdir(parents=True)

        local_cid = "99999999-8888-7777-6666-555555555555"
        dst_pid = "bbbb2222-2222-2222-2222-222222222222"
        dst_uri_enc = "file:///c%3A/users/bob/dev/_sync_pilot"
        dst_uri_dec = "file:///c:/users/bob/dev/_sync_pilot"

        (cfg_b / "projects" / f"{dst_pid}.json").write_text(
            json.dumps(
                {
                    "id": dst_pid,
                    "name": "_sync_pilot",
                    "projectResources": {"resources": [{"folderUri": dst_uri_enc}]},
                    "isWorkspaceOnly": False,
                }
            ),
            encoding="utf-8",
        )

        local_raw = _build_raw_summary("Local Existing Chat", dst_pid, dst_uri_enc, dst_uri_dec)
        sdb_b = agy_b / "conversation_summaries.db"
        s_con = sqlite3.connect(sdb_b)
        s_con.executescript(CONVERSATION_SUMMARIES_DDL)
        s_con.execute(
            """INSERT INTO conversation_summaries (
                conversation_id, title, preview, step_count, last_modified_time,
                workspace_uris, status, source, project_id, agent_name,
                parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                app_data_dir, raw_summary, group_id
            ) VALUES (?, 'Local Existing Chat', 'local', 1, '2026-12-17T09:00:00Z', ?, 'CASCADE_RUN_STATUS_IDLE', 'user', ?, '', '', 0, '', '', 0, 0, '2026-12-17T09:00:00Z', 0, 'antigravity', ?, '')""",
            (local_cid, json.dumps([dst_uri_enc]), dst_pid, local_raw),
        )
        s_con.commit()
        s_con.close()

        hub_b = agy_b / "agyhub_summaries_proto.pb"
        hub_b.write_bytes(
            pb_remap.encode_field_bytes(
                1,
                pb_remap.encode_field_bytes(1, local_cid.encode())
                + pb_remap.encode_field_bytes(2, local_raw),
            )
        )

        stale_wal = agy_b / "conversations" / f"{target_cid}.db-wal"
        stale_wal.write_bytes(b"STALE_WAL_GARBAGE")

        transfer.init_config(pdata_b, "laptop-b", shared_dir, "_sync_pilot", key_hex=shared_key)
        return agy_b, cfg_b, pdata_b, local_cid, dst_pid, dst_uri_enc, dst_uri_dec, stale_wal

    def test_process_interlock_refuses_antigravity_and_ignores_unrelated_language_server(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "f" * 64
            target_cid, _, enc_path = self._setup_machine_a_export(root, shared_dir, key)
            agy_b, cfg_b, pdata_b, _, _, _, _, _ = self._setup_machine_b(root, shared_dir, key, target_cid)

            sum_hash_before = _sha256(agy_b / "conversation_summaries.db")
            hub_hash_before = _sha256(agy_b / "agyhub_summaries_proto.pb")

            for running in (
                [("Antigravity.exe", "123", r"C:\Users\bob\AppData\Local\Programs\Antigravity\Antigravity.exe")],
                [("language_server_windows_x64.exe", "456", r"C:\Users\bob\.gemini\antigravity\bin\language_server_windows_x64.exe")],
                [("language_server.exe", "789", "")],  # unknown path falls back conservatively to block
            ):
                with self.assertRaises(RuntimeError):
                    transfer.import_session(
                        agy_b,
                        cfg_b,
                        pdata_b,
                        "_sync_pilot",
                        enc_file=enc_path,
                        process_lister=lambda procs=running: procs,
                    )
            self.assertEqual(_sha256(agy_b / "conversation_summaries.db"), sum_hash_before)
            self.assertEqual(_sha256(agy_b / "agyhub_summaries_proto.pb"), hub_hash_before)
            self.assertFalse((agy_b / "conversations" / f"{target_cid}.db").exists())

            # Unrelated IDE language server with clear non-Antigravity executable path must NOT block
            unrelated = [("language_server_windows_x64.exe", "999", r"C:\Program Files\OtherEditor\bin\language_server_windows_x64.exe")]
            res = transfer.import_session(
                agy_b,
                cfg_b,
                pdata_b,
                "_sync_pilot",
                enc_file=enc_path,
                process_lister=lambda: unrelated,
            )
            self.assertEqual(res["status"], "ok")

    def test_e2e_import_remaps_project_and_uri_and_rollback_restores_exact_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "e" * 64
            target_cid, src_pid, enc_path = self._setup_machine_a_export(root, shared_dir, key)
            agy_b, cfg_b, pdata_b, local_cid, dst_pid, dst_uri_enc, dst_uri_dec, stale_wal = self._setup_machine_b(
                root, shared_dir, key, target_cid
            )

            pre_sum_sha = _sha256(agy_b / "conversation_summaries.db")
            pre_hub_sha = _sha256(agy_b / "agyhub_summaries_proto.pb")

            res = transfer.import_session(
                agy_b,
                cfg_b,
                pdata_b,
                "_sync_pilot",
                enc_file=None,
                process_lister=lambda: [],
            )
            self.assertEqual(res["conversationId"], target_cid)
            self.assertEqual(res["dstProjectId"], dst_pid)
            self.assertEqual(res["dstWorkspaceUri"], dst_uri_enc)

            self.assertFalse(stale_wal.exists())
            self.assertTrue((agy_b / "conversations" / f"{target_cid}.db").is_file())
            self.assertTrue((agy_b / "brain" / target_cid / "artifact.md").is_file())
            self.assertTrue((agy_b / "annotations" / f"{target_cid}.pbtxt").is_file())

            cdb = sqlite3.connect(agy_b / "conversations" / f"{target_cid}.db")
            tmb_bytes = cdb.execute("SELECT data FROM trajectory_metadata_blob WHERE id='main'").fetchone()[0]
            cdb.close()
            self.assertIn(dst_pid.encode(), tmb_bytes)
            self.assertNotIn(src_pid.encode(), tmb_bytes)
            self.assertIn(dst_uri_enc.encode(), tmb_bytes)

            sdb = sqlite3.connect(agy_b / "conversation_summaries.db")
            rows = sdb.execute(
                "SELECT conversation_id, project_id, workspace_uris, raw_summary FROM conversation_summaries"
            ).fetchall()
            fts_row = sdb.execute(
                "SELECT user_step_byte_offsets, agent_step_byte_offsets, workspace, project FROM conversations_fts WHERE conversation_id = ?",
                (target_cid,),
            ).fetchone()
            sdb.close()
            by_cid = {r[0]: r for r in rows}
            self.assertIn(local_cid, by_cid)
            self.assertIn(target_cid, by_cid)
            self.assertEqual(fts_row, (b"\x00\x01\x02\x03", b"\x04\x05\x06\x07", dst_uri_enc, dst_pid))
            _, got_pid, got_uris, got_raw = by_cid[target_cid]
            self.assertEqual(got_pid, dst_pid)
            self.assertEqual(json.loads(got_uris), [dst_uri_enc])
            self.assertIn(dst_pid.encode(), got_raw)
            self.assertNotIn(src_pid.encode(), got_raw)
            self.assertIn(dst_uri_enc.encode(), got_raw)
            self.assertIn(dst_uri_dec.encode(), got_raw)

            hub_entries = pb_remap.parse_fields((agy_b / "agyhub_summaries_proto.pb").read_bytes())
            self.assertEqual(len(hub_entries), 2)
            hub_map = {}
            for _, _, entry_bytes in hub_entries:
                ef = pb_remap.parse_fields(entry_bytes)
                hub_map[ef[0][2].decode()] = ef[1][2]
            self.assertIn(local_cid, hub_map)
            self.assertIn(target_cid, hub_map)
            self.assertEqual(hub_map[target_cid], got_raw)

            # Immediate rollback (before summaries DB diverges) restores exact pre-import bytes
            transfer.rollback_backup(agy_b, pdata_b, backup_name="latest", process_lister=lambda: [])
            self.assertEqual(_sha256(agy_b / "conversation_summaries.db"), pre_sum_sha)
            self.assertEqual(_sha256(agy_b / "agyhub_summaries_proto.pb"), pre_hub_sha)
            self.assertFalse((agy_b / "conversations" / f"{target_cid}.db").exists())
            self.assertFalse((agy_b / "brain" / target_cid).exists())
            self.assertFalse((agy_b / "annotations" / f"{target_cid}.pbtxt").exists())

    def test_scoped_rollback_preserves_unrelated_conversations_created_after_import(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "5" * 64
            target_cid, _, enc_path = self._setup_machine_a_export(root, shared_dir, key)
            agy_b, cfg_b, pdata_b, local_cid, dst_pid, dst_uri_enc, dst_uri_dec, _ = self._setup_machine_b(
                root, shared_dir, key, target_cid
            )

            transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_path, process_lister=lambda: [])

            # Simulate user opening Antigravity on Machine B and creating a brand new unrelated conversation
            post_cid = "e9cf22aa-ce38-4521-9192-931a8c1864f8"
            post_raw = _build_raw_summary("New Unrelated Chat", dst_pid, dst_uri_enc, dst_uri_dec)
            sdb = sqlite3.connect(agy_b / "conversation_summaries.db")
            sdb.execute(
                """INSERT INTO conversation_summaries (
                    conversation_id, title, preview, step_count, last_modified_time,
                    workspace_uris, status, source, project_id, agent_name,
                    parent_conversation_id, nesting_depth, battle_id, winning_conversation_id,
                    not_fully_idle, killed, last_user_input_time, last_user_input_step_index,
                    app_data_dir, raw_summary, group_id
                ) VALUES (?, 'New Unrelated Chat', 'new', 1, '2026-12-18T12:00:00Z', ?, 'CASCADE_RUN_STATUS_IDLE', 'user', ?, '', '', 0, '', '', 0, 0, '2026-12-18T12:00:00Z', 0, 'antigravity', ?, '')""",
                (post_cid, json.dumps([dst_uri_enc]), dst_pid, post_raw),
            )
            sdb.commit()
            sdb.close()
            hub_path = agy_b / "agyhub_summaries_proto.pb"
            hub_path.write_bytes(pb_remap.upsert_hub_summaries_pb(hub_path.read_bytes(), post_cid, post_raw))

            # Rollback MUST revert only target_cid while preserving local_cid AND post_cid!
            transfer.rollback_backup(agy_b, pdata_b, backup_name="latest", process_lister=lambda: [])

            sdb = sqlite3.connect(agy_b / "conversation_summaries.db")
            cids = {r[0] for r in sdb.execute("SELECT conversation_id FROM conversation_summaries").fetchall()}
            sdb.close()
            self.assertNotIn(target_cid, cids)
            self.assertIn(local_cid, cids)
            self.assertIn(post_cid, cids)

            hub_bytes = hub_path.read_bytes()
            self.assertIsNone(pb_remap.get_hub_summary_pb(hub_bytes, target_cid))
            self.assertIsNotNone(pb_remap.get_hub_summary_pb(hub_bytes, local_cid))
            self.assertEqual(pb_remap.get_hub_summary_pb(hub_bytes, post_cid), post_raw)
            self.assertFalse((agy_b / "conversations" / f"{target_cid}.db").exists())

    def test_refuses_self_fallback_and_stale_or_downgrade_overwrite_unless_forced(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "4" * 64
            target_cid, src_pid, enc_a = self._setup_machine_a_export(
                root, shared_dir, key, step_count=3, last_modified="2026-12-17T10:00:00Z"
            )
            agy_b, cfg_b, pdata_b, _, _, _, _, _ = self._setup_machine_b(root, shared_dir, key, target_cid)

            # Machine A attempting auto-import when only desktop-a bundles exist MUST refuse self-fallback
            agy_a = root / "machine_a" / "antigravity"
            cfg_a = root / "machine_a" / "config"
            pdata_a = root / "machine_a" / "plugin_data"
            (cfg_a / "projects").mkdir(parents=True)
            (cfg_a / "projects" / f"{src_pid}.json").write_text(
                json.dumps(
                    {
                        "id": src_pid,
                        "name": "_sync_pilot",
                        "projectResources": {"resources": [{"folderUri": "file:///d%3A/work/_sync_pilot"}]},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                transfer.import_session(agy_a, cfg_a, pdata_a, "_sync_pilot", enc_file=None, process_lister=lambda: [])

            # A -> B initial import succeeds (3 steps)
            transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_a, process_lister=lambda: [])

            # Advance Machine B locally to 5 steps (newer than A's 3-step bundle)
            cdb_b = agy_b / "conversations" / f"{target_cid}.db"
            cb = sqlite3.connect(cdb_b)
            cb.execute("INSERT INTO steps VALUES (3, 'b-turn-3')")
            cb.execute("INSERT INTO steps VALUES (4, 'b-turn-4')")
            cb.commit()
            cb.close()
            sb = sqlite3.connect(agy_b / "conversation_summaries.db")
            sb.execute(
                "UPDATE conversation_summaries SET step_count = 5, last_modified_time = '2026-12-17T12:00:00Z' WHERE conversation_id = ?",
                (target_cid,),
            )
            sb.commit()
            sb.close()

            # Re-importing older 3-step bundle MUST be refused by default
            with self.assertRaises(RuntimeError):
                transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_a, process_lister=lambda: [])

            cb = sqlite3.connect(cdb_b)
            self.assertEqual(cb.execute("SELECT count(*) FROM steps").fetchone()[0], 5)
            cb.close()

            # With force=True, override is explicitly permitted
            transfer.import_session(
                agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_a, force=True, process_lister=lambda: []
            )
            cb = sqlite3.connect(cdb_b)
            self.assertEqual(cb.execute("SELECT count(*) FROM steps").fetchone()[0], 3)
            cb.close()

    def test_import_normalizes_running_status_and_cleans_stale_brain_and_annotations(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "3" * 64
            target_cid, _, enc_a = self._setup_machine_a_export(
                root,
                shared_dir,
                key,
                running=True,
                include_annotations=False,
                big_media=True,
            )
            agy_b, cfg_b, pdata_b, _, _, _, _, _ = self._setup_machine_b(root, shared_dir, key, target_cid)

            # Pre-populate stale files in Machine B brain & annotations + local big.mp4 that was skipped
            b_brain = agy_b / "brain" / target_cid
            b_brain.mkdir(parents=True)
            (b_brain / "stale_deleted.md").write_text("should be removed", encoding="utf-8")
            (b_brain / "big.mp4").write_bytes(b"LOCAL_MEDIA_KEEP")
            (agy_b / "annotations" / f"{target_cid}.pbtxt").write_text('note: "stale"\n', encoding="utf-8")

            transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_a, process_lister=lambda: [])

            # Status normalized to IDLE in SQLite and raw_summary
            sb = sqlite3.connect(agy_b / "conversation_summaries.db")
            st, nfi, raw = sb.execute(
                "SELECT status, not_fully_idle, raw_summary FROM conversation_summaries WHERE conversation_id = ?",
                (target_cid,),
            ).fetchone()
            sb.close()
            self.assertEqual(st, "CASCADE_RUN_STATUS_IDLE")
            self.assertEqual(nfi, 0)
            fdict = {fn: val for fn, wt, val in pb_remap.parse_fields(raw) if wt == 0}
            self.assertEqual(fdict.get(5), 1)
            self.assertNotIn(21, fdict)
            self.assertNotIn(26, fdict)

            # Stale files cleaned, skippedMedia preserved
            self.assertFalse((b_brain / "stale_deleted.md").exists())
            self.assertTrue((b_brain / "artifact.md").is_file())
            self.assertEqual((b_brain / "big.mp4").read_bytes(), b"LOCAL_MEDIA_KEEP")
            self.assertFalse((agy_b / "annotations" / f"{target_cid}.pbtxt").exists())

    def test_tampered_v2_ciphertext_and_created_at_fail_before_touching_machine_b(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "9" * 64
            target_cid, _, enc_path = self._setup_machine_a_export(root, shared_dir, key)
            agy_b, cfg_b, pdata_b, _, _, _, _, _ = self._setup_machine_b(root, shared_dir, key, target_cid)

            pre_sum_sha = _sha256(agy_b / "conversation_summaries.db")
            pre_hub_sha = _sha256(agy_b / "agyhub_summaries_proto.pb")

            # Tamper createdAt inside v2 header (downgrade/replay attack)
            raw = enc_path.read_bytes()
            (hlen,) = struct.unpack(">I", raw[5:9])
            hdr = json.loads(raw[9 : 9 + hlen].decode("utf-8"))
            hdr["createdAt"] = "2099-12-31T23:59:59Z"
            new_hb = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
            tampered_ts = enc_path.with_name("tampered_ts.session.enc")
            tampered_ts.write_bytes(b"AGYS2" + struct.pack(">I", len(new_hb)) + new_hb + raw[9 + hlen :])

            with self.assertRaises(RuntimeError):
                transfer.import_session(
                    agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=tampered_ts, process_lister=lambda: []
                )

            # Tamper ciphertext byte
            mut = bytearray(raw)
            mut[9 + hlen] ^= 0xFF
            enc_path.write_bytes(bytes(mut))
            with self.assertRaises(RuntimeError):
                transfer.import_session(
                    agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_path, process_lister=lambda: []
                )

            self.assertEqual(_sha256(agy_b / "conversation_summaries.db"), pre_sum_sha)
            self.assertEqual(_sha256(agy_b / "agyhub_summaries_proto.pb"), pre_hub_sha)
            self.assertFalse((agy_b / "conversations" / f"{target_cid}.db").exists())
            self.assertEqual(list((pdata_b / "backups").iterdir()), [])

    def test_select_by_conv_id_and_explicit_project_override_on_duplicate_basenames(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "6" * 64
            cid1 = "11111111-1111-1111-1111-111111111111"
            cid2 = "22222222-2222-2222-2222-222222222222"
            self._setup_machine_a_export(root, shared_dir, key, target_cid=cid1, title="First Chat")
            self._setup_machine_a_export(root, shared_dir, key, target_cid=cid2, title="Second Newer Chat")
            agy_b, cfg_b, pdata_b, _, dst_pid, dst_uri_enc, _, _ = self._setup_machine_b(root, shared_dir, key, cid1)

            # Add a second project sharing the same basename _sync_pilot
            dup_pid = "cccc3333-3333-3333-3333-333333333333"
            (cfg_b / "projects" / f"{dup_pid}.json").write_text(
                json.dumps(
                    {
                        "id": dup_pid,
                        "name": "_sync_pilot",
                        "projectResources": {"resources": [{"folderUri": "file:///e%3A/alt/_sync_pilot"}]},
                    }
                ),
                encoding="utf-8",
            )

            # Without override, ambiguous duplicate project names raise RuntimeError
            with self.assertRaises(RuntimeError):
                transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", conv_id=cid1, process_lister=lambda: [])

            # With explicit target_project_id AND conv_id=cid1, selects older cid1 into exact project
            res = transfer.import_session(
                agy_b,
                cfg_b,
                pdata_b,
                "_sync_pilot",
                conv_id=cid1,
                target_project_id=dup_pid,
                process_lister=lambda: [],
            )
            self.assertEqual(res["conversationId"], cid1)
            self.assertEqual(res["dstProjectId"], dup_pid)
            self.assertEqual(res["dstWorkspaceUri"], "file:///e%3A/alt/_sync_pilot")

    def test_doctor_handles_missing_node_gracefully_and_init_key_stdin_masks_existing(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            shared_dir.mkdir()
            agy_b = root / "agy"
            cfg_b = root / "cfg"
            pdata_b = root / "pdata"
            agy_b.mkdir()
            cfg_b.mkdir()

            # Init via --key-stdin without passing key on CLI argv
            key_hex = "a1" * 32
            buf = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(key_hex + "\n")), redirect_stdout(buf):
                rc = transfer.main(
                    [
                        "--plugin-data-dir",
                        str(pdata_b),
                        "init",
                        "--device",
                        "laptop",
                        "--shared-dir",
                        str(shared_dir),
                        "--project",
                        "_sync_pilot",
                        "--key-stdin",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual((pdata_b / "secret.key").read_text(encoding="utf-8").strip(), key_hex)

            # Re-running init when key already exists MUST NOT echo plaintext keyHex on stdout
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = transfer.main(
                    [
                        "--plugin-data-dir",
                        str(pdata_b),
                        "init",
                        "--device",
                        "laptop",
                        "--shared-dir",
                        str(shared_dir),
                        "--project",
                        "_sync_pilot",
                    ]
                )
            self.assertEqual(rc2, 0)
            out2 = json.loads(buf2.getvalue())
            self.assertNotIn(key_hex, buf2.getvalue())
            self.assertEqual(out2["keyStatus"], "existing")

            # Missing node in doctor MUST return nodeVersion=None instead of crashing
            with mock.patch.object(transfer.subprocess, "run", side_effect=FileNotFoundError("node not found")):
                report = transfer.doctor(agy_b, cfg_b, pdata_b, project_slug="_sync_pilot", process_lister=lambda: [])
            self.assertIsNone(report["nodeVersion"])
            self.assertFalse(report["readyForExport"])
            self.assertFalse(report["readyForImport"])

    def test_prune_storage_caps_local_backups_and_remote_bundles(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            pdata = root / "pdata"
            transfer.init_config(pdata, "desktop-a", shared_dir, "_sync_pilot", key_hex="8" * 64)

            backups_root = pdata / "backups"
            for i in range(1, 7):
                d = backups_root / f"20261217-10000{i}"
                d.mkdir(parents=True)
                (d / "backup_manifest.json").write_text("{}", encoding="utf-8")

            sessions_dir = shared_dir / "sessions" / "_sync_pilot"
            sessions_dir.mkdir(parents=True)
            for i in range(1, 6):
                (sessions_dir / f"desktop-a__20261217-10000{i}__abcd000{i}.session.enc").write_bytes(b"AGYS2")

            res = transfer.prune_storage(pdata, "_sync_pilot", keep_backups=2, keep_remote=2)
            self.assertEqual(res["deletedBackups"], 4)
            self.assertEqual(res["deletedRemoteBundles"], 3)
            self.assertEqual(len([p for p in backups_root.iterdir() if p.is_dir()]), 2)
            self.assertEqual(len(list(sessions_dir.glob("*.session.enc"))), 2)

    def test_roundtrip_reimport_updates_existing_session_without_duplication_and_doctor(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shared_dir = root / "shared"
            key = "7" * 64
            target_cid, src_pid, enc_a = self._setup_machine_a_export(
                root, shared_dir, key, step_count=1, last_modified="2026-12-17T10:00:00Z"
            )
            agy_b, cfg_b, pdata_b, _, _, _, _, _ = self._setup_machine_b(root, shared_dir, key, target_cid)

            agy_a = root / "machine_a" / "antigravity"
            cfg_a = root / "machine_a" / "config"
            pdata_a = root / "machine_a" / "plugin_data"
            (cfg_a / "projects").mkdir(parents=True)
            (cfg_a / "projects" / f"{src_pid}.json").write_text(
                json.dumps(
                    {
                        "id": src_pid,
                        "name": "_sync_pilot",
                        "projectResources": {"resources": [{"folderUri": "file:///d%3A/work/_sync_pilot"}]},
                    }
                ),
                encoding="utf-8",
            )

            doc_unreg = transfer.doctor(agy_b, cfg_b, pdata_b, project_slug="missing_proj", process_lister=lambda: [])
            self.assertTrue(doc_unreg["readyForExport"])
            self.assertFalse(doc_unreg["targetProjectRegistered"])
            self.assertFalse(doc_unreg["readyForImport"])

            doc_ok = transfer.doctor(agy_b, cfg_b, pdata_b, project_slug="_sync_pilot", process_lister=lambda: [])
            self.assertTrue(doc_ok["readyForImport"])

            # A -> B import
            transfer.import_session(agy_b, cfg_b, pdata_b, "_sync_pilot", enc_file=enc_a, process_lister=lambda: [])

            # Simulate B adding 2 more turns & updating summary timestamp/count & artifact, then exporting back
            cdb_b = agy_b / "conversations" / f"{target_cid}.db"
            con_b = sqlite3.connect(cdb_b)
            con_b.execute("INSERT INTO steps VALUES (1, 'b-turn-1')")
            con_b.execute("INSERT INTO steps VALUES (2, 'b-turn-2')")
            con_b.commit()
            con_b.close()
            sb = sqlite3.connect(agy_b / "conversation_summaries.db")
            sb.execute(
                "UPDATE conversation_summaries SET step_count = 3, last_modified_time = '2026-12-17T11:00:00Z' WHERE conversation_id = ?",
                (target_cid,),
            )
            sb.commit()
            sb.close()
            (agy_b / "brain" / target_cid / "artifact.md").write_text("# Updated on B\n", encoding="utf-8")
            enc_b = transfer.export_session(agy_b, pdata_b, target_cid, "_sync_pilot")

            pre_a_db_sha = _sha256(agy_a / "conversations" / f"{target_cid}.db")
            (agy_a / "agyhub_summaries_proto.pb").write_bytes(b"")

            # B -> A re-import (auto-select peer bundle from laptop-b)
            res_back = transfer.import_session(
                agy_a, cfg_a, pdata_a, "_sync_pilot", enc_file=None, process_lister=lambda: []
            )
            self.assertEqual(Path(res_back["importedFrom"]).resolve(), enc_b.resolve())

            con_a = sqlite3.connect(agy_a / "conversations" / f"{target_cid}.db")
            steps = con_a.execute("SELECT idx, content FROM steps ORDER BY idx").fetchall()
            con_a.close()
            self.assertEqual(
                steps, [(0, "secret passphrase: ALPHA-7 step-0"), (1, "b-turn-1"), (2, "b-turn-2")]
            )
            self.assertEqual((agy_a / "brain" / target_cid / "artifact.md").read_text(encoding="utf-8"), "# Updated on B\n")

            sdb_a = sqlite3.connect(agy_a / "conversation_summaries.db")
            cnt = sdb_a.execute(
                "SELECT count(*) FROM conversation_summaries WHERE conversation_id = ?", (target_cid,)
            ).fetchone()[0]
            sdb_a.close()
            self.assertEqual(cnt, 1)

            transfer.rollback_backup(agy_a, pdata_a, backup_name="latest", process_lister=lambda: [])
            self.assertEqual(_sha256(agy_a / "conversations" / f"{target_cid}.db"), pre_a_db_sha)
            self.assertEqual((agy_a / "brain" / target_cid / "artifact.md").read_text(encoding="utf-8"), "# Pilot Artifact\n")

    def test_cli_rollback_accepts_both_latest_flag_and_name_arg(self):
        parser = transfer._build_parser()
        a1 = parser.parse_args(["rollback", "--latest"])
        a2 = parser.parse_args(["rollback", "--name", "20261217-160000"])
        self.assertEqual(a1.command, "rollback")
        self.assertTrue(a1.latest)
        self.assertEqual(a2.name, "20261217-160000")


if __name__ == "__main__":
    unittest.main()
