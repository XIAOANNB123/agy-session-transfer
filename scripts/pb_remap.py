"""Pure-Python protobuf wire-format parser and remapper for Antigravity summaries."""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import quote, unquote

_VALID_WIRE_TYPES = {0, 1, 2, 5}
_MAX_FIELD_NUM = (1 << 29) - 1  # Protobuf wire spec maximum: 536,870,911
_DRIVE_URI_RE = re.compile(r"^(file:///)([a-zA-Z])(?::|%3[aA])(/.*)?$")
_PCT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_URI_BOUNDARY_LOOKAHEAD = r"(?=$|/|\\|\"|'|\s|\)|\]|,)"


def encode_varint(n: int) -> bytes:
    """Encode a non-negative integer as protobuf base-128 varint."""
    if n < 0:
        raise ValueError(f"Varint cannot encode negative integer: {n}")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_varint(buf: bytes, pos: int) -> tuple[int, int]:
    """Decode a protobuf base-128 varint starting at pos."""
    val = 0
    shift = 0
    for _ in range(10):
        if pos >= len(buf):
            raise ValueError("Truncated varint in protobuf buffer")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Varint exceeds 10 bytes")


def encode_field_varint(field_num: int, val: int) -> bytes:
    """Encode a wire-type 0 (varint) protobuf field."""
    if field_num <= 0 or field_num > _MAX_FIELD_NUM:
        raise ValueError(f"Invalid protobuf field number: {field_num}")
    tag = encode_varint((field_num << 3) | 0)
    return tag + encode_varint(val)


def encode_field_bytes(field_num: int, payload: bytes) -> bytes:
    """Encode a wire-type 2 (length-delimited) protobuf field."""
    if field_num <= 0 or field_num > _MAX_FIELD_NUM:
        raise ValueError(f"Invalid protobuf field number: {field_num}")
    tag = encode_varint((field_num << 3) | 2)
    return tag + encode_varint(len(payload)) + payload


def _parse_fields_with_spans(buf: bytes) -> list[tuple[int, int, Any, int, int]]:
    pos = 0
    end = len(buf)
    fields: list[tuple[int, int, Any, int, int]] = []
    while pos < end:
        start = pos
        tag, pos = decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > _MAX_FIELD_NUM or wire_type not in _VALID_WIRE_TYPES:
            raise ValueError(f"Invalid protobuf tag: field={field_num}, wire_type={wire_type}")
        if wire_type == 0:
            value, pos = decode_varint(buf, pos)
        elif wire_type == 1:
            if pos + 8 > end:
                raise ValueError("Truncated fixed64 field")
            value = buf[pos : pos + 8]
            pos += 8
        elif wire_type == 2:
            length, pos = decode_varint(buf, pos)
            if pos + length > end:
                raise ValueError("Truncated length-delimited field")
            value = buf[pos : pos + length]
            pos += length
        else:  # wire_type == 5
            if pos + 4 > end:
                raise ValueError("Truncated fixed32 field")
            value = buf[pos : pos + 4]
            pos += 4
        fields.append((field_num, wire_type, value, start, pos))
    return fields


def parse_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """Strictly parse a protobuf wire buffer into (field_num, wire_type, value) tuples."""
    return [(fn, wt, val) for fn, wt, val, _, _ in _parse_fields_with_spans(buf)]


def _has_control_bytes(buf: bytes) -> bool:
    for b in buf:
        if b < 0x20 and b not in (0x09, 0x0A, 0x0D):
            return True
        if b == 0x7F:
            return True
    return False


def _pct_lower_hex(uri: str) -> str:
    return _PCT_HEX_RE.sub(lambda m: m.group(0).lower(), uri)


def _pct_upper_hex(uri: str) -> str:
    return _PCT_HEX_RE.sub(lambda m: m.group(0).upper(), uri)


def _uri_forms(uri: str) -> dict[str, Any]:
    """Return canonical URI forms plus drive-case & percent-case variants for source matching."""
    decoded = unquote(uri)
    m = _DRIVE_URI_RE.match(decoded)
    if m:
        prefix, drive, rest_dec = m.group(1), m.group(2), m.group(3) or ""
        rest_enc_up = quote(rest_dec, safe="/")
        rest_enc_lo = _pct_lower_hex(rest_enc_up)
        decoded_norm = f"{prefix}{drive}:{rest_dec}"
        pct_upper = f"{prefix}{drive}%3A{rest_enc_up}"
        pct_lower = f"{prefix}{drive}%3a{rest_enc_lo}"
        pct_mixed_1 = f"{prefix}{drive}%3a{rest_enc_up}"
        pct_mixed_2 = f"{prefix}{drive}%3A{rest_enc_lo}"
        swapped = drive.swapcase()
        swap_dec = f"{prefix}{swapped}:{rest_dec}"
        swap_up = f"{prefix}{swapped}%3A{rest_enc_up}"
        swap_lo = f"{prefix}{swapped}%3a{rest_enc_lo}"
        swap_m1 = f"{prefix}{swapped}%3a{rest_enc_up}"
        swap_m2 = f"{prefix}{swapped}%3A{rest_enc_lo}"
        return {
            "exact": uri,
            "decoded": decoded_norm,
            "pct_upper": pct_upper,
            "pct_lower": pct_lower,
            "pct_variants": [pct_upper, pct_lower, pct_mixed_1, pct_mixed_2, _pct_upper_hex(uri), _pct_lower_hex(uri)],
            "swap_decoded": swap_dec,
            "swap_pct_variants": [swap_up, swap_lo, swap_m1, swap_m2],
        }
    pct_up = quote(decoded, safe="/:")
    return {
        "exact": uri,
        "decoded": decoded,
        "pct_upper": pct_up,
        "pct_lower": _pct_lower_hex(pct_up),
        "pct_variants": [pct_up, _pct_lower_hex(pct_up), _pct_upper_hex(uri), _pct_lower_hex(uri)],
        "swap_decoded": "",
        "swap_pct_variants": [],
    }


def _build_replacement_specs(
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> tuple[dict[str, str], set[str]]:
    """Build merged replacement map (without overwriting exact mappings) and identify URI keys."""
    replacements: dict[str, str] = {}
    uri_keys: set[str] = set()

    def _add(old: str, new: str, is_uri: bool) -> None:
        if old and new and old != new and old not in replacements:
            replacements[old] = new
            if is_uri:
                uri_keys.add(old)

    if src_pid and dst_pid and src_pid != dst_pid:
        _add(src_pid, dst_pid, is_uri=False)

    if dst_uri:
        d = _uri_forms(dst_uri)
        d_exact = d["exact"]
        d_dec = d["decoded"]
        d_pct_canonical = d["exact"] if ("%3A" in d_exact or "%3a" in d_exact) else d["pct_upper"]
        for src_uri in src_uris:
            if not src_uri or src_uri == dst_uri:
                continue
            s = _uri_forms(src_uri)
            # Register exact first so canonical variants never clobber exact mapping.
            _add(s["exact"], d_exact, is_uri=True)
            _add(s["decoded"], d_dec, is_uri=True)
            for v in s["pct_variants"]:
                _add(v, d_pct_canonical, is_uri=True)
            if s["swap_decoded"]:
                _add(s["swap_decoded"], d_dec, is_uri=True)
            for v in s["swap_pct_variants"]:
                _add(v, d_pct_canonical, is_uri=True)

    return replacements, uri_keys


def _compile_single_pass_replacer(
    replacements: dict[str, str],
    uri_keys: set[str],
) -> Callable[[str], str]:
    """Compile a single-pass boundary-safe regex replacer (eliminates double-substitution & sibling corruption)."""
    clean_map = {k: v for k, v in replacements.items() if k and k != v}
    if not clean_map:
        return lambda text: text

    patterns: list[str] = []
    for key in sorted(clean_map.keys(), key=len, reverse=True):
        esc = re.escape(key)
        if key in uri_keys:
            patterns.append(f"{esc}{_URI_BOUNDARY_LOOKAHEAD}")
        else:
            patterns.append(f"(?<![0-9a-fA-F-]){esc}(?![0-9a-fA-F-])")

    regex = re.compile("|".join(patterns))
    return lambda text: regex.sub(lambda m: clean_map[m.group(0)], text)


def _remap_message_bytes(
    raw: bytes,
    replace_fn: Callable[[str], str],
    depth: int = 0,
) -> tuple[bytes, bool]:
    """Recursively remap wire-type 2 strings/nested messages, returning (bytes, changed)."""
    spans = _parse_fields_with_spans(raw)
    out = bytearray()
    any_changed = False

    for fn, wt, val, start, end in spans:
        if wt != 2:
            out.extend(raw[start:end])
            continue

        # Attempt nested message remapping first if payload parses cleanly as a protobuf message.
        # Guard against falsely recursing into clean printable text leaves when depth >= 0.
        remapped_nested = None
        nested_changed = False
        if val:
            try:
                candidate, child_changed = _remap_message_bytes(val, replace_fn, depth=depth + 1)
                if child_changed:
                    remapped_nested = candidate
                    nested_changed = True
            except ValueError:
                pass

        if nested_changed and remapped_nested is not None:
            out.extend(encode_field_bytes(fn, remapped_nested))
            any_changed = True
            continue

        try:
            text = val.decode("utf-8")
        except UnicodeDecodeError:
            out.extend(raw[start:end])
            continue

        if not _has_control_bytes(val):
            new_text = replace_fn(text)
            if new_text != text:
                out.extend(encode_field_bytes(fn, new_text.encode("utf-8")))
                any_changed = True
                continue

        out.extend(raw[start:end])

    return (bytes(out), any_changed) if any_changed else (raw, False)


def remap_protobuf_strings(raw: bytes, replacements: dict[str, str], uri_keys: set[str] | None = None) -> bytes:
    """Walk protobuf wire format and replace matching UTF-8 leaf strings in a single pass."""
    if not raw or not replacements:
        return raw
    replace_fn = _compile_single_pass_replacer(replacements, uri_keys or set())
    remapped, _ = _remap_message_bytes(raw, replace_fn)
    return remapped


def remap_text(
    text: str,
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> str:
    """Single-pass boundary-safe text remapper for SQLite columns such as conversations_fts."""
    if not text:
        return text
    replacements, uri_keys = _build_replacement_specs(src_pid, dst_pid, src_uris, dst_uri)
    if not replacements:
        return text
    return _compile_single_pass_replacer(replacements, uri_keys)(text)


def remap_raw_summary_multi(
    raw: bytes,
    src_pid: str,
    dst_pid: str,
    src_uris: list[str],
    dst_uri: str,
) -> bytes:
    """Remap project_id and all source workspace URI variants in a single pass."""
    if not raw:
        return raw
    replacements, uri_keys = _build_replacement_specs(src_pid, dst_pid, src_uris, dst_uri)
    if not replacements:
        return raw
    return remap_protobuf_strings(raw, replacements, uri_keys=uri_keys)


def remap_raw_summary(
    raw: bytes,
    src_pid: str,
    dst_pid: str,
    src_uri: str,
    dst_uri: str,
) -> bytes:
    """Remap project_id and workspace URI variants inside raw_summary protobuf bytes."""
    return remap_raw_summary_multi(raw, src_pid, dst_pid, [src_uri] if src_uri else [], dst_uri)


def normalize_raw_summary_idle(raw: bytes) -> bytes:
    """Normalize active-turn RUNNING status (f5=2, f21=1, f26=1) to IDLE (f5=1) inside raw_summary."""
    if not raw:
        return raw
    spans = _parse_fields_with_spans(raw)
    is_running = any(fn == 5 and wt == 0 and val == 2 for fn, wt, val, _, _ in spans)
    if not is_running:
        return raw
    out = bytearray()
    for fn, wt, val, start, end in spans:
        if fn == 5 and wt == 0 and val == 2:
            out.extend(encode_field_varint(5, 1))
        elif fn in (21, 26) and wt == 0:
            continue
        else:
            out.extend(raw[start:end])
    return bytes(out)


def _extract_hub_entry_cid_and_raw(entry_bytes: bytes) -> tuple[str | None, bytes | None]:
    try:
        entry_fields = parse_fields(entry_bytes)
    except ValueError:
        return None, None
    entry_cid: str | None = None
    entry_raw: bytes | None = None
    for e_fn, e_wt, e_val in entry_fields:
        if e_fn == 1 and e_wt == 2 and entry_cid is None:
            entry_cid = e_val.decode("utf-8", errors="replace")
        elif e_fn == 2 and e_wt == 2 and entry_raw is None:
            entry_raw = e_val
    return entry_cid, entry_raw


def get_hub_summary_pb(pb_bytes: bytes, conversation_id: str) -> bytes | None:
    """Return raw_summary payload bytes for conversation_id inside agyhub_summaries_proto.pb, or None."""
    if not pb_bytes:
        return None
    for fn, wt, val, _, _ in _parse_fields_with_spans(pb_bytes):
        if fn == 1 and wt == 2:
            entry_cid, entry_raw = _extract_hub_entry_cid_and_raw(val)
            if entry_cid == conversation_id:
                return entry_raw if entry_raw is not None else b""
    return None


def remove_hub_summary_pb(pb_bytes: bytes, conversation_id: str) -> bytes:
    """Remove conversation_id entry from agyhub_summaries_proto.pb, preserving all others."""
    if not pb_bytes:
        return pb_bytes
    out = bytearray()
    for fn, wt, val, start, end in _parse_fields_with_spans(pb_bytes):
        if fn == 1 and wt == 2:
            entry_cid, _ = _extract_hub_entry_cid_and_raw(val)
            if entry_cid == conversation_id:
                continue
        out.extend(pb_bytes[start:end])
    return bytes(out)


def upsert_hub_summaries_pb(
    pb_bytes: bytes,
    conversation_id: str,
    remapped_raw_summary: bytes,
) -> bytes:
    """Replace or append conversation_id entry in agyhub_summaries_proto.pb, preserving all others."""
    new_entry_payload = encode_field_bytes(1, conversation_id.encode("utf-8")) + encode_field_bytes(
        2, remapped_raw_summary
    )
    new_entry_wire = encode_field_bytes(1, new_entry_payload)

    if not pb_bytes:
        return new_entry_wire

    top_spans = _parse_fields_with_spans(pb_bytes)
    out = bytearray()
    replaced = False

    for fn, wt, val, start, end in top_spans:
        if fn == 1 and wt == 2:
            entry_cid, _ = _extract_hub_entry_cid_and_raw(val)
            if entry_cid == conversation_id:
                if not replaced:
                    out.extend(new_entry_wire)
                    replaced = True
                continue
        out.extend(pb_bytes[start:end])

    if not replaced:
        out.extend(new_entry_wire)

    return bytes(out)
