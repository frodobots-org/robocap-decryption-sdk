#!/usr/bin/env python3
"""Generate the shared encrypted-MCAP fixtures under test-vectors/mcap/.

Plays the device's part (spec/mcap-encryption.md): writes one small
recording twice from the same records, once plain and once encrypted under a
random CEK wrapped with a test RSA public key, plus a repaired variant and a
set of tampered copies. manifest.json lists every
case and what each SDK must answer for it (output file or error code).

This writer is independent of the SDK's decryptor: it is the reference the
decryptors are checked against. Re-running it makes new random CEKs, so the
committed fixtures change; both SDKs' tests read whatever manifest.json says.

    python scripts/generate_mcap_test_vectors.py \
        --public-key ../test-vectors/keys/frodobot_123_v2/rsa_public_spki.pem \
        --robocap-id frodobot_123 --key-version 2 \
        --out ../test-vectors/mcap
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import random
import struct
import zlib
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"\x89MCAP0\r\n"
OP_HEADER, OP_FOOTER, OP_SCHEMA, OP_CHANNEL, OP_MESSAGE, OP_CHUNK, OP_MESSAGE_INDEX = 1, 2, 3, 4, 5, 6, 7
OP_CHUNK_INDEX, OP_ATTACHMENT, OP_ATTACHMENT_INDEX, OP_STATISTICS = 8, 9, 10, 11
OP_METADATA, OP_METADATA_INDEX, OP_SUMMARY_OFFSET, OP_DATA_END = 12, 13, 14, 15

SCHEME_V2, CIPHER_V2 = "robocap-mcap-aes128gcm/1", "aes-128-gcm"

# What each expected error means, independent of the SDK's error names: another implementation
# passes a case when it refuses the file for a reason of the same class.
ERROR_CLASS = {
    "ERR_MCAP_CHUNK_AUTH": "tampered",
    "ERR_MCAP_CHUNK_SEQUENCE": "tampered",
    "ERR_MCAP_INDEX_MISMATCH": "tampered",
    "ERR_MCAP_TAIL_AUTH": "tampered",
    "ERR_MCAP_TAIL_MISSING": "tampered",
    "ERR_MCAP_CHUNK_DAMAGED": "damaged",
    "ERR_MCAP_UNCLOSED": "unclosed",
    "ERR_MCAP_SCHEME_UNSUPPORTED": "unsupported",
    "ERR_MCAP_NOT_ENCRYPTED": "not_encrypted",
}
ERROR_CLASS_TEXT = {
    "tampered": "authentication failed: data, a description, the metadata or the set of chunks was changed",
    "damaged": "accidental corruption: envelope size, CRC or index count wrong",
    "unclosed": "the file was never closed (no footer), e.g. an unrepaired .mcap.part",
    "unsupported": "unknown encryption scheme",
    "not_encrypted": "a plain MCAP: nothing to decrypt",
}


def crc32(data: bytes, crc: int = 0) -> int:
    return zlib.crc32(data, crc) & 0xFFFFFFFF


def s(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def smap(values: dict[str, str]) -> bytes:
    body = b"".join(s(k) + s(v) for k, v in values.items())
    return struct.pack("<I", len(body)) + body


def rec(opcode: int, content: bytes) -> bytes:
    return struct.pack("<BQ", opcode, len(content)) + content


def header() -> bytes:
    return rec(OP_HEADER, s("") + s("omni-specs"))


def schema(schema_id: int, name: str, data: bytes) -> bytes:
    return rec(OP_SCHEMA, struct.pack("<H", schema_id) + s(name) + s("protobuf")
               + struct.pack("<I", len(data)) + data)


def channel(channel_id: int, schema_id: int, topic: str, metadata: dict[str, str]) -> bytes:
    return rec(OP_CHANNEL, struct.pack("<HH", channel_id, schema_id) + s(topic) + s("protobuf")
               + smap(metadata))


def metadata(name: str, values: dict[str, str]) -> bytes:
    return rec(OP_METADATA, s(name) + smap(values))


def attachment(name: str, media_type: str, data: bytes, log_time: int) -> bytes:
    body = struct.pack("<QQ", log_time, log_time) + s(name) + s(media_type) + struct.pack("<Q", len(data)) + data
    return rec(OP_ATTACHMENT, body + struct.pack("<I", crc32(body)))


def build_recording(rng: random.Random) -> dict:
    """Description records, chunks of (channel, seq, log_time, data) and closing values."""
    schemas = [
        schema(1, "robocap.Video", b"\x0a\x10video-descriptor" + bytes(rng.randrange(256) for _ in range(24))),
        schema(2, "robocap.Imu", b"\x0a\x0eimu-descriptor" + bytes(rng.randrange(256) for _ in range(16))),
    ]
    channels_before = [
        channel(1, 1, "/robocap/left-eye/image-raw", {"format": "h265"}),
        channel(2, 2, "/robocap/imu", {}),
    ]
    channel_mid = channel(3, 1, "/robowrist/right_down/image-raw", {"format": "h264"})
    channel_late = channel(4, 2, "/robowrist/imu", {})

    t0 = 1_784_519_099_000_000_000
    chunks = []
    seqs = {1: 0, 2: 0, 3: 0}
    for k in range(4):
        msgs = []
        for i in range(6):
            ch = 1 if i % 3 == 0 else 2
            if k >= 2 and i == 5:
                ch = 3
            log_time = t0 + (k * 6 + i) * 10_000_000
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(20, 120)))
            msgs.append((ch, seqs[ch], log_time, data))
            seqs[ch] += 1
        chunks.append(msgs)
    return {
        "schemas": schemas,
        "channels_before": channels_before,
        "channel_mid": channel_mid,      # written after chunk 1, used by chunks 2 and 3
        "channel_late": channel_late,    # written after the last chunk, used by none
        "chunks": chunks,
        "t0": t0,
    }


def chunk_records(msgs: list) -> tuple[bytes, list[bytes], int, int]:
    """(message records, Message Index contents in channel order, start, end)."""
    records = bytearray()
    per_channel: dict[int, list[tuple[int, int]]] = {}
    for ch, seq, log_time, data in msgs:
        per_channel.setdefault(ch, []).append((log_time, len(records)))
        records += rec(OP_MESSAGE, struct.pack("<HIQQ", ch, seq, log_time, log_time) + data)
    indexes = []
    for ch in sorted(per_channel):
        entries = b"".join(struct.pack("<QQ", t, o) for t, o in per_channel[ch])
        indexes.append(struct.pack("<HI", ch, len(entries)) + entries)
    times = [m[2] for m in msgs]
    return bytes(records), indexes, min(times), max(times)


def closing_records(rec_spec: dict, *, repaired: bool) -> list[bytes]:
    meta = {
        "device": {"robocap_id": "frodobot_123", "software_version": "test"},
        "recording_metadata": {"task": "fixture"},
        "supplemental": {"robocap": {}},
    }
    if repaired:
        meta["supplemental"]["robocap"]["repair"] = {"interrupted": True, "truncated_bytes": 1234}
    body = json.dumps(meta, sort_keys=True).encode()
    return [
        attachment("metadata.json", "application/json", body, rec_spec["t0"]),
        metadata("robocap", {"robocap_id": "frodobot_123", "segment": "1",
                             "session_start_utc": "2026-11-27T07:13:44+00:00"}),
    ]


def string_at(d: bytes, p: int) -> tuple[str, int]:
    n = struct.unpack_from("<I", d, p)[0]
    return d[p + 4:p + 4 + n].decode(), p + 4 + n


def finish_file(body: bytearray) -> bytes:
    """Data End, Summary, Summary Offsets, Footer and closing magic for a data section.

    body is the magic plus every data-section record. The summary is derived from those records
    the way the device lays it out, for plain and encrypted files alike: Schemas, Channels,
    Statistics, Chunk Indexes, Attachment Indexes, Metadata Indexes, each group present only if
    non-empty, then one Summary Offset per group.
    """
    out = bytearray(body)
    schemas, channels, chunk_index, attachment_index, metadata_index = [], [], [], [], []
    counts: dict[int, int] = {}
    messages = 0
    start_t = end_t = None
    pos = len(MAGIC)
    pending = None   # [start, end, chunk offset, chunk length, {channel: index offset}, index bytes, compression, csize, usize]
    while pos < len(body):
        opcode, length = struct.unpack_from("<BQ", body, pos)
        content = bytes(body[pos + 9:pos + 9 + length])
        r = bytes(body[pos:pos + 9 + length])
        if opcode != OP_MESSAGE_INDEX and pending is not None:
            st, en, at, ln, offs, ib, comp, cs, us = pending
            packed = b"".join(struct.pack("<HQ", c, o) for c, o in sorted(offs.items()))
            chunk_index.append(rec(OP_CHUNK_INDEX, struct.pack("<QQQQ", st, en, at, ln) + struct.pack("<I", len(packed))
                                   + packed + struct.pack("<Q", ib) + s(comp) + struct.pack("<QQ", cs, us)))
            pending = None
        if opcode == OP_SCHEMA:
            schemas.append(r)
        elif opcode == OP_CHANNEL:
            channels.append(r)
        elif opcode == OP_CHUNK:
            st, en, us = struct.unpack_from("<QQQ", content, 0)
            comp, p = string_at(content, 28)
            cs = struct.unpack_from("<Q", content, p)[0]
            pending = [st, en, pos, len(r), {}, 0, comp, cs, us]
        elif opcode == OP_MESSAGE_INDEX:
            ch, n = struct.unpack_from("<HI", content, 0)
            pending[4][ch] = pos
            pending[5] += len(r)
            for e in range(n // 16):
                t = struct.unpack_from("<Q", content, 6 + 16 * e)[0]
                counts[ch] = counts.get(ch, 0) + 1
                messages += 1
                start_t = t if start_t is None else min(start_t, t)
                end_t = t if end_t is None else max(end_t, t)
        elif opcode == OP_ATTACHMENT:
            log_time, create_time = struct.unpack_from("<QQ", content, 0)
            name, p = string_at(content, 16)
            media, p = string_at(content, p)
            size = struct.unpack_from("<Q", content, p)[0]
            attachment_index.append(rec(OP_ATTACHMENT_INDEX, struct.pack("<QQQQQ", pos, len(r), log_time, create_time, size)
                                        + s(name) + s(media)))
        elif opcode == OP_METADATA:
            metadata_index.append(rec(OP_METADATA_INDEX, struct.pack("<QQ", pos, len(r)) + s(string_at(content, 0)[0])))
        pos += 9 + length
    out += rec(OP_DATA_END, struct.pack("<I", crc32(bytes(body))))

    packed_counts = b"".join(struct.pack("<HQ", c, n) for c, n in sorted(counts.items()))
    stats = struct.pack("<QHIIIIQQ", messages, len(schemas), len(channels), len(attachment_index), len(metadata_index),
                        len(chunk_index), start_t or 0, end_t or 0) + struct.pack("<I", len(packed_counts)) + packed_counts
    summary_start = len(out)
    summary = bytearray()
    offsets_rec = bytearray()
    for opcode, group in ((OP_SCHEMA, schemas), (OP_CHANNEL, channels), (OP_STATISTICS, [rec(OP_STATISTICS, stats)]),
                          (OP_CHUNK_INDEX, chunk_index), (OP_ATTACHMENT_INDEX, attachment_index),
                          (OP_METADATA_INDEX, metadata_index)):
        if not group:
            continue
        group_start = summary_start + len(summary)
        for r in group:
            summary += r
        offsets_rec += rec(OP_SUMMARY_OFFSET, struct.pack("<BQQ", opcode, group_start,
                                                          summary_start + len(summary) - group_start))
    summary_offset_start = summary_start + len(summary)
    summary += offsets_rec
    footer = struct.pack("<BQ", OP_FOOTER, 20) + struct.pack("<QQ", summary_start, summary_offset_start)
    footer += struct.pack("<I", crc32(footer, crc32(bytes(summary))))
    return bytes(out + summary + footer + MAGIC)


def write_plain(rec_spec: dict, *, repaired: bool, drop_chunks: tuple[int, ...] = ()) -> bytes:
    """The plain file the device writes without a key: what decrypting the encrypted twin must give."""
    out = bytearray(MAGIC)
    out += header()
    for r in rec_spec["schemas"] + rec_spec["channels_before"]:
        out += r
    for k, msgs in enumerate(rec_spec["chunks"]):
        if k == 2:
            out += rec_spec["channel_mid"]
        if k in drop_chunks:
            continue
        records, indexes, start, end = chunk_records(msgs)
        out += rec(OP_CHUNK, struct.pack("<QQQI", start, end, len(records), crc32(records)) + s("")
                   + struct.pack("<Q", len(records)) + records)
        out += b"".join(rec(OP_MESSAGE_INDEX, c) for c in indexes)
    out += rec_spec["channel_late"]
    for r in closing_records(rec_spec, repaired=repaired):
        out += r
    return finish_file(out)


def write_encrypted(rec_spec: dict, cek: bytes, wrapped_b64: str, *, robocap_id: str, key_version: str,
                    repaired: bool) -> tuple[bytes, dict]:
    """The device's encrypted file, and every intermediate value of its authentication."""
    out = bytearray(MAGIC)
    desc = hashlib.sha256()
    described: list[dict] = []

    def describe(r: bytes, kind: str) -> None:
        described.append({"record": kind, "offset": len(out), "length": len(r), "sha256": hashlib.sha256(r).hexdigest()})
        out.extend(r)
        desc.update(r)

    describe(header(), "Header")
    describe(metadata("robocap.encryption", {"scheme": SCHEME_V2, "robocap_id": robocap_id,
                                             "key_version": key_version, "cek_wrapped_b64": wrapped_b64}),
             "Metadata robocap.encryption")
    for r in rec_spec["schemas"]:
        describe(r, "Schema")
    for r in rec_spec["channels_before"]:
        describe(r, "Channel")
    tags = bytearray()
    chunks_mid: list[dict] = []
    for k, msgs in enumerate(rec_spec["chunks"]):
        if k == 2:
            describe(rec_spec["channel_mid"], "Channel")
        records, indexes, start, end = chunk_records(msgs)
        index_recs = b"".join(rec(OP_MESSAGE_INDEX, c) for c in indexes)
        nonce = struct.pack(">IQ", 0, k)
        aad = (b"robocap-mcap-chunk" + struct.pack(">Q", k)
               + struct.pack("<QQQI", start, end, len(records), len(indexes)) + desc.digest() + index_recs)
        sealed = AESGCM(cek).encrypt(nonce, records, aad)   # ciphertext || tag
        tags += sealed[-16:]
        env = nonce + sealed + struct.pack("<I", len(indexes))
        env += struct.pack("<I", crc32(env))
        chunks_mid.append({
            "seq": k,
            "chunk_offset": len(out),
            "message_start_time": start,
            "message_end_time": end,
            "uncompressed_size": len(records),
            "message_index_count": len(indexes),
            "description_records": len(described),
            "description_digest_hex": desc.hexdigest(),
            "nonce_hex": nonce.hex(),
            "aad_hex": aad.hex(),
            "tag_hex": sealed[-16:].hex(),
            "envelope_crc32": crc32(env[:-4]),
            "plaintext_sha256": hashlib.sha256(records).hexdigest(),
        })
        out += rec(OP_CHUNK, struct.pack("<QQQI", start, end, len(records), 0) + s(CIPHER_V2)
                   + struct.pack("<Q", len(env)) + env)
        out += index_recs
    describe(rec_spec["channel_late"], "Channel")
    closing = closing_records(rec_spec, repaired=repaired)
    for r in closing:
        out += r
    tail = None
    if not repaired:
        tags_digest = hashlib.sha256(bytes(tags)).digest()
        aad = (b"robocap-mcap-tail" + desc.digest() + struct.pack("<Q", len(rec_spec["chunks"]))
               + tags_digest + b"".join(closing))
        tag = AESGCM(cek).encrypt(struct.pack(">IQ", 1, 0), b"", aad)
        tail = {
            "nonce_hex": struct.pack(">IQ", 1, 0).hex(),
            "description_digest_hex": desc.hexdigest(),
            "chunk_count": len(rec_spec["chunks"]),
            "tags_sha256_hex": tags_digest.hex(),
            "closing_records": len(closing),
            "aad_hex": aad.hex(),
            "tag_hex": tag.hex(),
        }
        out += metadata("robocap.auth", {"tag": tag.hex(), "chunks": str(len(rec_spec["chunks"]))})
    intermediate = {
        "cek_hex": cek.hex(),
        "description_records": described,
        "description_digest_final_hex": desc.hexdigest(),
        "chunks": chunks_mid,
        "tail": tail,
    }
    return finish_file(out), intermediate


# ---- tampering -------------------------------------------------------------

def parse(data: bytes) -> list[list]:
    out, pos = [], len(MAGIC)
    while pos + 9 <= len(data) - len(MAGIC):
        opcode, length = struct.unpack_from("<BQ", data, pos)
        out.append([opcode, bytearray(data[pos + 9:pos + 9 + length])])
        pos += 9 + length
    return out


def build(records: list) -> bytes:
    return MAGIC + b"".join(struct.pack("<BQ", op, len(c)) + bytes(c) for op, c in records) + MAGIC


def name_of(content: bytes) -> str:
    n = struct.unpack_from("<I", content, 0)[0]
    return bytes(content[4:4 + n]).decode()


def find(records: list, opcode: int, nth: int = 0, name: str | None = None) -> int:
    seen = 0
    for i, (op, content) in enumerate(records):
        if op != opcode:
            continue
        if name is not None:
            label = name_of(content[16:]) if op == OP_ATTACHMENT else name_of(content)
            if label != name:
                continue
        if seen == nth:
            return i
        seen += 1
    raise KeyError((opcode, nth, name))


def envelope_span(content: bytes) -> tuple[int, int]:
    n = struct.unpack_from("<I", content, 28)[0]
    p = 28 + 4 + n
    size = struct.unpack_from("<Q", content, p)[0]
    return p + 8, size


def fix_envelope_crc(content: bytearray) -> None:
    start, size = envelope_span(content)
    body = bytes(content[start:start + size - 4])
    struct.pack_into("<I", content, start + size - 4, crc32(body))


def chunk_group(records: list, nth: int) -> tuple[int, int]:
    """[start, stop) of the nth chunk and its Message Indexes."""
    i = find(records, OP_CHUNK, nth)
    j = i + 1
    while j < len(records) and records[j][0] == OP_MESSAGE_INDEX:
        j += 1
    return i, j


def replace_map_value(content: bytearray, key: str, new: str) -> bytearray:
    name = name_of(content)
    p = 4 + len(name.encode())
    total = struct.unpack_from("<I", content, p)[0]
    q, end, values = p + 4, p + 4 + total, {}
    while q < end:
        kn = struct.unpack_from("<I", content, q)[0]
        k = bytes(content[q + 4:q + 4 + kn]).decode()
        q += 4 + kn
        vn = struct.unpack_from("<I", content, q)[0]
        values[k] = bytes(content[q + 4:q + 4 + vn]).decode()
        q += 4 + vn
    values[key] = new
    return bytearray(s(name) + smap(values))


def tampered_cases(enc: bytes) -> dict[str, tuple[bytes, str]]:
    cases: dict[str, tuple[bytes, str]] = {}

    def case(name: str, code: str, mutate) -> None:
        records = parse(enc)
        mutate(records)
        cases[name] = (build(records), code)

    def flip_ciphertext(records, fix_crc):
        content = records[find(records, OP_CHUNK, 1)][1]
        start, _ = envelope_span(content)
        content[start + 12 + 5] ^= 0x01
        if fix_crc:
            fix_envelope_crc(content)

    case("chunk_crc_damaged", "ERR_MCAP_CHUNK_DAMAGED", lambda r: flip_ciphertext(r, False))
    case("chunk_ciphertext_changed", "ERR_MCAP_CHUNK_AUTH", lambda r: flip_ciphertext(r, True))

    def flip_tag(records):
        content = records[find(records, OP_CHUNK, 1)][1]
        start, size = envelope_span(content)
        content[start + size - 8 - 1] ^= 0x80
        fix_envelope_crc(content)
    case("chunk_tag_changed", "ERR_MCAP_CHUNK_AUTH", flip_tag)

    def chunk_time(records):
        content = records[find(records, OP_CHUNK, 0)][1]
        struct.pack_into("<Q", content, 8, struct.unpack_from("<Q", content, 8)[0] + 1)
    case("chunk_header_time_changed", "ERR_MCAP_CHUNK_AUTH", chunk_time)

    def index_time(records):
        i, _ = chunk_group(records, 0)
        content = records[i + 1][1]
        struct.pack_into("<Q", content, 6, struct.unpack_from("<Q", content, 6)[0] + 1)
    case("message_index_time_changed", "ERR_MCAP_CHUNK_AUTH", index_time)

    def key_version(records):
        i = find(records, OP_METADATA, name="robocap.encryption")
        records[i][1] = replace_map_value(records[i][1], "key_version", "9")
    case("key_record_changed", "ERR_MCAP_CHUNK_AUTH", key_version)

    def schema_changed(records):
        records[find(records, OP_SCHEMA, 1)][1][-1] ^= 0x01
    case("schema_changed", "ERR_MCAP_CHUNK_AUTH", schema_changed)

    def topic_changed(records):
        content = records[find(records, OP_CHANNEL, 0)][1]
        idx = bytes(content).index(b"left-eye")
        content[idx:idx + 8] = b"rght-eye"
    case("channel_topic_changed", "ERR_MCAP_CHUNK_AUTH", topic_changed)

    def metadata_json_changed(records):
        content = records[find(records, OP_ATTACHMENT, name="metadata.json")][1]
        idx = bytes(content).index(b"fixture")
        content[idx:idx + 7] = b"FIXTURE"
    case("metadata_json_changed", "ERR_MCAP_TAIL_AUTH", metadata_json_changed)

    def robocap_changed(records):
        i = find(records, OP_METADATA, name="robocap")
        records[i][1] = replace_map_value(records[i][1], "segment", "7")
    case("robocap_metadata_changed", "ERR_MCAP_TAIL_AUTH", robocap_changed)

    def auth_changed(records):
        i = find(records, OP_METADATA, name="robocap.auth")
        content = records[i][1]
        idx = bytes(content).index(b"tag") + 3 + 4
        content[idx] = ord("0") if content[idx] != ord("0") else ord("1")
    case("auth_tag_changed", "ERR_MCAP_TAIL_AUTH", auth_changed)

    def drop_middle(records):
        i, j = chunk_group(records, 1)
        del records[i:j]
    case("middle_chunk_removed", "ERR_MCAP_CHUNK_SEQUENCE", drop_middle)

    def swap(records):
        a0, a1 = chunk_group(records, 0)
        b0, b1 = chunk_group(records, 1)
        first, second = records[a0:a1], records[b0:b1]
        records[a0:b1] = second + records[a1:b0] + first
    case("chunks_swapped", "ERR_MCAP_CHUNK_SEQUENCE", swap)

    def drop_last(records):
        i, j = chunk_group(records, 3)
        del records[i:j]
    case("last_chunk_removed", "ERR_MCAP_TAIL_AUTH", drop_last)

    def drop_auth(records):
        del records[find(records, OP_METADATA, name="robocap.auth")]
    case("auth_removed", "ERR_MCAP_TAIL_MISSING", drop_auth)

    def bad_scheme(records):
        i = find(records, OP_METADATA, name="robocap.encryption")
        records[i][1] = replace_map_value(records[i][1], "scheme", "robocap-mcap-aes256gcm/9")
    case("unknown_scheme", "ERR_MCAP_SCHEME_UNSUPPORTED", bad_scheme)


    # Records after robocap.auth are covered by no tag: none may follow it but Data End.
    def after_auth(new_record):
        def mutate(records):
            i = find(records, OP_METADATA, name="robocap.auth")
            records.insert(i + 1, list(new_record(records)))
        return mutate

    case("metadata_after_auth", "ERR_MCAP_TAIL_AUTH", after_auth(
        lambda r: [OP_METADATA, bytearray(metadata("forged", {"operator": "someone else"})[9:])]))
    case("attachment_after_auth", "ERR_MCAP_TAIL_AUTH", after_auth(
        lambda r: [OP_ATTACHMENT, bytearray(attachment("forged.json", "application/json", b"{}", 0)[9:])]))
    case("channel_after_auth", "ERR_MCAP_TAIL_AUTH", after_auth(
        lambda r: [OP_CHANNEL, bytearray(channel(9, 1, "/forged/image-raw", {"format": "h264"})[9:])]))
    case("auth_duplicated", "ERR_MCAP_TAIL_AUTH", after_auth(
        lambda r: [OP_METADATA, bytearray(r[find(r, OP_METADATA, name="robocap.auth")][1])]))

    # Cut inside the summary: Data End is there, the footer is not.
    cases["unclosed"] = (enc[: len(enc) - len(MAGIC) - 29 - 5], "ERR_MCAP_UNCLOSED")
    # Cut in the middle of a chunk, the way an unrepaired .mcap.part ends.
    records = parse(enc)
    i, _ = chunk_group(records, 2)
    cut = len(MAGIC) + sum(9 + len(c) for _, c in records[:i]) + 9 + len(records[i][1]) // 2
    cases["truncated_mid_chunk"] = (enc[:cut], "ERR_MCAP_UNCLOSED")
    return cases


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--robocap-id", required=True)
    parser.add_argument("--key-version", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261127, help="seed for the recorded data (not the CEKs)")
    args = parser.parse_args()

    public_key = serialization.load_pem_public_key(args.public_key.read_bytes())
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def wrap(cek: bytes) -> str:
        return base64.b64encode(public_key.encrypt(cek, oaep)).decode()

    rec_spec = build_recording(random.Random(args.seed))
    out = args.out
    (out / "tampered").mkdir(parents=True, exist_ok=True)

    plain = write_plain(rec_spec, repaired=False)
    plain_repaired = write_plain(rec_spec, repaired=True)
    plain_skip1 = write_plain(rec_spec, repaired=False, drop_chunks=(1,))

    cek_v2 = os.urandom(16)
    enc_v2, mid_v2 = write_encrypted(rec_spec, cek_v2, wrap(cek_v2), robocap_id=args.robocap_id,
                                     key_version=args.key_version, repaired=False)
    cek_rep = os.urandom(16)
    enc_rep, mid_rep = write_encrypted(rec_spec, cek_rep, wrap(cek_rep), robocap_id=args.robocap_id,
                                       key_version=args.key_version, repaired=True)

    files = {
        "plain.mcap": plain,
        "plain_repaired.mcap": plain_repaired,
        "plain_without_chunk1.mcap": plain_skip1,
        "closed.mcap": enc_v2,
        "repaired.mcap": enc_rep,
    }
    tampered = tampered_cases(enc_v2)
    for name, (data, _) in tampered.items():
        files[f"tampered/{name}.mcap"] = data
    for rel, data in files.items():
        (out / rel).write_bytes(data)

    ok = lambda f, plain_file, verification, **opts: {  # noqa: E731
        "file": f, "options": opts, "expect": "ok", "plain": plain_file, "verification": verification,
    }
    cases = [
        ok("closed.mcap", "plain.mcap", "authenticated", chunks=4, skipped_chunks=0, messages=24),
        ok("repaired.mcap", "plain_repaired.mcap", "repaired", chunks=4, skipped_chunks=0, messages=24),
        ok("tampered/auth_removed.mcap", "plain.mcap", "tail_unauthenticated",
           allow_unauthenticated_tail=True, chunks=4, skipped_chunks=0, messages=24),
        ok("tampered/chunk_ciphertext_changed.mcap", "plain_without_chunk1.mcap", "authenticated",
           skip_bad=True, chunks=3, skipped_chunks=1, messages=18),
        {"file": "plain.mcap", "options": {}, "expect": "error", "error": "ERR_MCAP_NOT_ENCRYPTED"},
    ]
    for name, (_, code) in tampered.items():
        cases.append({"file": f"tampered/{name}.mcap", "options": {}, "expect": "error", "error": code})
    for c in cases:
        opts = c["options"]
        c["expected"] = {k: opts.pop(k) for k in ("chunks", "skipped_chunks", "messages") if k in opts}
        if c["expect"] == "error":
            c["error_class"] = ERROR_CLASS[c["error"]]

    manifest = {
        "description": "Encrypted MCAP fixtures (spec/mcap-encryption.md). Generated by "
                       "python/scripts/generate_mcap_test_vectors.py; do not edit by hand.",
        "robocap_id": args.robocap_id,
        "key_version": args.key_version,
        "public_key": "keys/frodobot_123_v2/rsa_public_spki.pem",
        "private_key": "keys/frodobot_123_v2/rsa_private_pkcs8.pem",
        "user_private_key": "keys/frodobot_123_v2/user_private.pem",
        "error_classes": ERROR_CLASS_TEXT,
        "cases": cases,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    intermediate = {
        "description": "Intermediate values of the authentication of the fixtures, for debugging an "
                       "implementation step by step (spec/mcap-encryption.md). The CEKs belong to these test "
                       "files only and are wrapped with the public test key. Generated with the fixtures; do "
                       "not edit by hand.",
        "private_key": "keys/frodobot_123_v2/rsa_private_pkcs8.pem",
        "files": {"closed.mcap": mid_v2, "repaired.mcap": mid_rep},
    }
    (out / "intermediate.json").write_text(json.dumps(intermediate, indent=2) + "\n")
    print(f"wrote {len(files)} files and {len(cases)} cases to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
