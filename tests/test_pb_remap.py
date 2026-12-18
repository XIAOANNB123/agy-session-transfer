import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import pb_remap


class TestPbRemap(unittest.TestCase):
    def test_remap_different_length_uri_and_uuid_recomputes_nested_lengths(self):
        src_pid = "11111111-1111-1111-1111-111111111111"
        dst_pid = "22222222-2222-2222-2222-222222222222"
        src_uri = "file:///d%3A/work/_sync_pilot"
        dst_uri = "file:///c%3A/users/alice/dev/_sync_pilot"

        nested = (
            pb_remap.encode_field_bytes(1, src_pid.encode())
            + pb_remap.encode_field_bytes(2, src_uri.encode())
        )
        raw = (
            pb_remap.encode_field_bytes(1, b"title-keep")
            + pb_remap.encode_field_bytes(9, b"file:///d:/work/_sync_pilot")
            + pb_remap.encode_field_bytes(17, nested)
        )
        out = pb_remap.remap_raw_summary(raw, src_pid, dst_pid, src_uri, dst_uri)
        self.assertIn(dst_pid.encode(), out)
        self.assertNotIn(src_pid.encode(), out)
        self.assertIn(dst_uri.encode(), out)
        self.assertIn(b"file:///c:/users/alice/dev/_sync_pilot", out)
        parsed = pb_remap.parse_fields(out)
        self.assertEqual([fn for fn, _, _ in parsed], [1, 9, 17])
        inner = pb_remap.parse_fields(parsed[2][2])
        self.assertEqual(inner[0][2], dst_pid.encode())
        self.assertEqual(inner[1][2], dst_uri.encode())

    def test_preserves_binary_packed_fields_and_handles_real_nested_layout(self):
        src_pid = "e0c2a95c-2ace-4569-8589-de906f12a1b2"
        dst_pid = "99999999-aaaa-bbbb-cccc-dddddddddddd"
        src_uri = "file:///d%3A/work/_sync_pilot"
        dst_uri = "file:///c%3A/dev/box/_sync_pilot"
        packed_varints = bytes.fromhex("ccd068cdd1bd32cfd1bd32c3ecbe32")

        ws_msg = pb_remap.encode_field_bytes(1, b"file:///d:/work/_sync_pilot")
        f17 = (
            pb_remap.encode_field_bytes(1, ws_msg)
            + pb_remap.encode_field_bytes(7, src_uri.encode())
            + pb_remap.encode_field_bytes(15, packed_varints)
            + pb_remap.encode_field_bytes(18, src_pid.encode())
        )
        raw = pb_remap.encode_field_bytes(9, ws_msg) + pb_remap.encode_field_bytes(17, f17)

        out = pb_remap.remap_raw_summary(raw, src_pid, dst_pid, src_uri, dst_uri)
        parsed = pb_remap.parse_fields(out)
        self.assertEqual(pb_remap.parse_fields(parsed[0][2])[0][2], b"file:///c:/dev/box/_sync_pilot")
        inner = pb_remap.parse_fields(parsed[1][2])
        self.assertEqual(pb_remap.parse_fields(inner[0][2])[0][2], b"file:///c:/dev/box/_sync_pilot")
        self.assertEqual(inner[1][2], dst_uri.encode())
        self.assertEqual(inner[2][2], packed_varints)
        self.assertEqual(inner[3][2], dst_pid.encode())

    def test_upsert_hub_summaries_pb_preserves_other_entries(self):
        cid1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        cid2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        cid3 = "cccccccc-cccc-cccc-cccc-cccccccccccc"
        e1 = pb_remap.encode_field_bytes(
            1, pb_remap.encode_field_bytes(1, cid1.encode()) + pb_remap.encode_field_bytes(2, b"old1")
        )
        e2 = pb_remap.encode_field_bytes(
            1, pb_remap.encode_field_bytes(1, cid2.encode()) + pb_remap.encode_field_bytes(2, b"keep2")
        )
        hub = e1 + e2

        updated = pb_remap.upsert_hub_summaries_pb(hub, cid1, b"new1-longer")
        entries = pb_remap.parse_fields(updated)
        self.assertEqual(len(entries), 2)
        self.assertEqual(pb_remap.parse_fields(entries[0][2])[1][2], b"new1-longer")
        self.assertEqual(entries[1][2], pb_remap.parse_fields(e2)[0][2])

        appended = pb_remap.upsert_hub_summaries_pb(updated, cid3, b"brandnew3")
        self.assertEqual(len(pb_remap.parse_fields(appended)), 3)
        self.assertEqual(pb_remap.parse_fields(pb_remap.parse_fields(appended)[2][2])[0][2], cid3.encode())

    def test_parse_fields_rejects_truncated_and_invalid_wire_types(self):
        with self.assertRaises(ValueError):
            pb_remap.parse_fields(b"\x0f")  # wire type 7 invalid
        with self.assertRaises(ValueError):
            pb_remap.parse_fields(b"\x0a\x10short")  # truncated length-delimited

    def test_remap_handles_percent_encoded_spaces_and_drive_casing(self):
        src_pid = "11111111-1111-1111-1111-111111111111"
        dst_pid = "22222222-2222-2222-2222-222222222222"
        src_uri = "file:///d%3A/My%20Work/_sync_pilot"
        dst_uri = "file:///c%3A/Users/Alice%20Bob/_sync_pilot"

        ws_decoded = pb_remap.encode_field_bytes(1, b"file:///D:/My Work/_sync_pilot")
        f17 = (
            pb_remap.encode_field_bytes(1, ws_decoded)
            + pb_remap.encode_field_bytes(7, src_uri.encode())
            + pb_remap.encode_field_bytes(18, src_pid.encode())
        )
        raw = pb_remap.encode_field_bytes(9, ws_decoded) + pb_remap.encode_field_bytes(17, f17)

        out = pb_remap.remap_raw_summary(raw, src_pid, dst_pid, src_uri, dst_uri)
        parsed = pb_remap.parse_fields(out)
        self.assertEqual(
            pb_remap.parse_fields(parsed[0][2])[0][2],
            b"file:///c:/Users/Alice Bob/_sync_pilot",
        )
        inner = pb_remap.parse_fields(parsed[1][2])
        self.assertEqual(
            pb_remap.parse_fields(inner[0][2])[0][2],
            b"file:///c:/Users/Alice Bob/_sync_pilot",
        )
        self.assertEqual(inner[1][2], dst_uri.encode())
        self.assertEqual(inner[2][2], dst_pid.encode())

    def test_single_pass_prevents_double_substitution_and_sibling_path_corruption(self):
        src_pid = "11111111-1111-1111-1111-111111111111"
        dst_pid = "22222222-2222-2222-2222-222222222222"

        # Case 1: dst starts with drive-case variant of src -> MUST NOT become proj_b_b
        raw1 = pb_remap.encode_field_bytes(7, b"file:///d%3A/work/proj")
        out1 = pb_remap.remap_raw_summary(
            raw1, src_pid, dst_pid, "file:///d%3A/work/proj", "file:///D%3A/work/proj_b"
        )
        self.assertEqual(pb_remap.parse_fields(out1)[0][2], b"file:///D%3A/work/proj_b")

        # Case 2: sibling path proj_backup must NOT be rewritten, while child path proj/sub MUST be rewritten
        raw2 = (
            pb_remap.encode_field_bytes(7, b"file:///d%3A/work/proj_backup/a.txt")
            + pb_remap.encode_field_bytes(8, b"file:///d%3A/work/proj/sub/a.txt")
        )
        out2 = pb_remap.remap_raw_summary(
            raw2, src_pid, dst_pid, "file:///d%3A/work/proj", "file:///c%3A/dev/proj"
        )
        fields2 = pb_remap.parse_fields(out2)
        self.assertEqual(fields2[0][2], b"file:///d%3A/work/proj_backup/a.txt")
        self.assertEqual(fields2[1][2], b"file:///c%3A/dev/proj/sub/a.txt")

    def test_remaps_lowercase_percent_cjk_multi_uri_and_high_extension_field_numbers(self):
        src_pid = "11111111-1111-1111-1111-111111111111"
        dst_pid = "22222222-2222-2222-2222-222222222222"
        src_uri = "file:///d%3A/work/%E9%A1%B9%E7%9B%AE"
        dst_uri = "file:///c%3A/dev/%E9%A1%B9%E7%9B%AE"

        raw = (
            pb_remap.encode_field_bytes(7, b"file:///d%3a/work/%e9%a1%b9%e7%9b%ae")
            + pb_remap.encode_field_bytes(600_000, src_pid.encode())
        )
        out = pb_remap.remap_raw_summary_multi(raw, src_pid, dst_pid, [src_uri, "file:///d%3A/other"], dst_uri)
        fields = pb_remap.parse_fields(out)
        self.assertEqual(fields[0][2], dst_uri.encode())
        self.assertEqual(fields[1][0], 600_000)
        self.assertEqual(fields[1][2], dst_pid.encode())

    def test_normalize_raw_summary_idle_rewrites_running_status_only(self):
        # Running summary: f1=title, f5=2 (RUNNING), f21=1, f26=1, f28=4
        tag = lambda fn, wt: pb_remap.encode_varint((fn << 3) | wt)
        running_raw = (
            pb_remap.encode_field_bytes(1, b"Title")
            + tag(5, 0) + pb_remap.encode_varint(2)
            + tag(21, 0) + pb_remap.encode_varint(1)
            + tag(26, 0) + pb_remap.encode_varint(1)
            + tag(28, 0) + pb_remap.encode_varint(4)
        )
        norm = pb_remap.normalize_raw_summary_idle(running_raw)
        fdict = {fn: val for fn, wt, val in pb_remap.parse_fields(norm)}
        self.assertEqual(fdict[1], b"Title")
        self.assertEqual(fdict[5], 1)
        self.assertNotIn(21, fdict)
        self.assertNotIn(26, fdict)
        self.assertEqual(fdict[28], 4)

        # Already IDLE summary must remain byte-for-byte identical
        idle_raw = (
            pb_remap.encode_field_bytes(1, b"Idle")
            + tag(5, 0) + pb_remap.encode_varint(1)
            + tag(28, 0) + pb_remap.encode_varint(4)
        )
        self.assertEqual(pb_remap.normalize_raw_summary_idle(idle_raw), idle_raw)

    def test_hub_pb_get_remove_and_malformed_entry_resilience(self):
        cid1 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        cid2 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
        e1 = pb_remap.encode_field_bytes(
            1, pb_remap.encode_field_bytes(1, cid1.encode()) + pb_remap.encode_field_bytes(2, b"payload1")
        )
        e2 = pb_remap.encode_field_bytes(
            1, pb_remap.encode_field_bytes(1, cid2.encode()) + pb_remap.encode_field_bytes(2, b"payload2")
        )
        hub = e1 + e2

        self.assertEqual(pb_remap.get_hub_summary_pb(hub, cid1), b"payload1")
        self.assertIsNone(pb_remap.get_hub_summary_pb(hub, "cccccccc-cccc-cccc-cccc-cccccccccccc"))

        removed = pb_remap.remove_hub_summary_pb(hub, cid1)
        self.assertIsNone(pb_remap.get_hub_summary_pb(removed, cid1))
        self.assertEqual(pb_remap.get_hub_summary_pb(removed, cid2), b"payload2")

        # Malformed unrelated entry in field 1 must not crash upsert
        bad_entry = pb_remap.encode_field_bytes(1, b"\x0f\xff\xff")
        updated = pb_remap.upsert_hub_summaries_pb(bad_entry + e2, cid1, b"fresh1")
        self.assertEqual(pb_remap.get_hub_summary_pb(updated, cid1), b"fresh1")
        self.assertEqual(pb_remap.get_hub_summary_pb(updated, cid2), b"payload2")


if __name__ == "__main__":
    unittest.main()
