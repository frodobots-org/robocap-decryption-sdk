"""Decrypt and authenticate encrypted Robocap MCAP recordings (spec/mcap-encryption.md).

The file is read one record at a time and written to a temporary file next to
the output, which only takes the output name once every check has passed. A
failed check leaves no output behind.
"""

from __future__ import annotations

import hashlib
import logging
import os
import struct
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import BinaryIO

from robocap_decryption_sdk.auth.ownership import verify_customer_private_key
from robocap_decryption_sdk.config import CEK_BYTES, CUSTOMER_ID_PATTERN, DEFAULT_SDK_ROOT
from robocap_decryption_sdk.crypto.aes_mcap import GcmAuthError, gcm_open
from robocap_decryption_sdk.errors import ErrorCode, RobocapError
from robocap_decryption_sdk.io.mcap_enc import (
    AUTH_NONCE,
    AUTH_RECORD,
    CIPHER_V2,
    ENVELOPE_OVERHEAD_V2,
    KEY_RECORD,
    MAGIC,
    NONCE_BYTES,
    OP_ATTACHMENT,
    OP_ATTACHMENT_INDEX,
    OP_CHANNEL,
    OP_CHUNK,
    OP_CHUNK_INDEX,
    OP_DATA_END,
    OP_FOOTER,
    OP_HEADER,
    OP_MESSAGE,
    OP_MESSAGE_INDEX,
    OP_METADATA,
    OP_METADATA_INDEX,
    OP_SCHEMA,
    OP_STATISTICS,
    OP_SUMMARY_OFFSET,
    TAG_BYTES,
    McapKeyRecord,
    chunk_aad,
    chunk_nonce,
    crc32,
    find_key_record,
    is_repaired_metadata_json,
    iter_record_heads,
    parse_attachment,
    put_string,
    read_content,
    record_bytes,
    string_at,
    string_map_at,
    tail_aad,
    u16,
    u32,
    u64,
)
from robocap_decryption_sdk.vault.key_vault import KeyVault
from robocap_decryption_sdk.vault.layout import ensure_private_dir

logger = logging.getLogger(__name__)


class McapVerification(str, Enum):
    """How much of a decrypted file the GCM tags vouched for."""

    AUTHENTICATED = "authenticated"
    """Data, descriptions, closing metadata and the set of chunks."""

    REPAIRED = "repaired"
    """Chunks and descriptions; metadata.json, robocap and missing tail chunks are not."""

    TAIL_UNAUTHENTICATED = "tail_unauthenticated"
    """No robocap.auth, decrypted on request: same coverage as REPAIRED."""


_VERIFICATION_TEXT = {
    McapVerification.AUTHENTICATED: (
        "authenticated: data, descriptions, metadata and the set of chunks"
    ),
    McapVerification.REPAIRED: (
        "repaired file: chunks and descriptions authenticated; metadata.json, "
        "robocap and whether chunks are missing at the end are not"
    ),
    McapVerification.TAIL_UNAUTHENTICATED: (
        "no robocap.auth: chunks and descriptions authenticated; metadata.json, "
        "robocap and completeness are not"
    ),
}


def describe_verification(verification: McapVerification) -> str:
    return _VERIFICATION_TEXT[verification]


@dataclass
class McapStreamResult:
    scheme: str
    chunks: int
    skipped_chunks: int
    messages: int
    verification: McapVerification
    skipped_details: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.skipped_chunks == 0


@dataclass
class DecryptMcapResult:
    output_path: Path
    customer_id: str
    rsa_key_version: int
    key_version: str
    scheme: str
    chunks: int
    skipped_chunks: int
    messages: int
    verification: McapVerification
    skipped_details: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.skipped_chunks == 0

    def verification_text(self) -> str:
        text = describe_verification(self.verification)
        if self.skipped_chunks:
            text = (
                f"INCOMPLETE OUTPUT: {self.skipped_chunks} chunk(s) failed and were "
                f"left out (file as recorded: {text})"
            )
        return text


class _ChunkFailure(Exception):
    def __init__(self, code: ErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _Output:
    """Output file with its running offset and data-section CRC."""

    def __init__(self, f: BinaryIO) -> None:
        self._f = f
        self.position = 0
        self.data_crc = 0

    def raw(self, data: bytes) -> None:
        self._f.write(data)
        self.position += len(data)

    def emit(self, rec: bytes) -> int:
        at = self.position
        self.raw(rec)
        self.data_crc = crc32(rec, self.data_crc)
        return at


def _check_messages(plain: bytes, indexes: list[bytes], seq: int) -> None:
    """The Message Index records must describe exactly the messages of the chunk."""
    messages: dict[int, tuple[int, int]] = {}
    p = 0
    while p < len(plain):
        if p + 9 > len(plain) or plain[p] != OP_MESSAGE:
            raise _ChunkFailure(
                ErrorCode.ERR_MCAP_INDEX_MISMATCH,
                f"chunk {seq}: no message record at offset {p}",
            )
        length = u64(plain, p + 1)
        if length < 22 or p + 9 + length > len(plain):
            raise _ChunkFailure(
                ErrorCode.ERR_MCAP_INDEX_MISMATCH,
                f"chunk {seq}: message at offset {p} is malformed",
            )
        messages[p] = (u16(plain, p + 9), u64(plain, p + 15))
        p += 9 + length
    listed = 0
    for content in indexes:
        channel = u16(content, 0)
        entries = u32(content, 2)
        for e in range(entries // 16):
            log_time, offset = struct.unpack_from("<QQ", content, 6 + 16 * e)
            if messages.get(offset) != (channel, log_time):
                raise _ChunkFailure(
                    ErrorCode.ERR_MCAP_INDEX_MISMATCH,
                    f"chunk {seq}: message index of channel {channel} does not match the chunk",
                )
            listed += 1
    if listed != len(messages):
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_INDEX_MISMATCH,
            f"chunk {seq}: {len(messages)} messages, {listed} indexed",
        )


def _open_chunk(
    content: bytes,
    indexes: list[bytes],
    seq: int,
    *,
    scheme: str,
    cek: bytes,
    description_digest: bytes,
) -> tuple[int, int, int, int, bytes]:
    """(start, end, uncompressed, plain_crc, plain) of one encrypted chunk."""
    if len(content) < 32:
        raise _ChunkFailure(ErrorCode.ERR_MCAP_CHUNK_DAMAGED, f"chunk {seq}: record too short")
    start, end, uncompressed, plain_crc = struct.unpack_from("<QQQI", content, 0)
    try:
        compression, p = string_at(content, 28)
    except RobocapError as exc:
        raise _ChunkFailure(ErrorCode.ERR_MCAP_CHUNK_DAMAGED, f"chunk {seq}: {exc.message}") from exc
    if p + 8 > len(content):
        raise _ChunkFailure(ErrorCode.ERR_MCAP_CHUNK_DAMAGED, f"chunk {seq}: record too short")
    records_size = u64(content, p)
    env = content[p + 8:p + 8 + records_size]

    if compression != CIPHER_V2:
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_DAMAGED,
            f"chunk {seq}: compression {compression!r} does not match {scheme}",
        )
    if records_size != uncompressed + ENVELOPE_OVERHEAD_V2 or len(env) != records_size:
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_DAMAGED,
            f"chunk {seq}: envelope size does not match",
        )
    count_at = records_size - 8
    if crc32(env[:count_at + 4]) != u32(env, count_at + 4):
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_DAMAGED,
            f"chunk {seq}: envelope CRC mismatch (damaged)",
        )
    if u32(env, count_at) != len(indexes):
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_DAMAGED,
            f"chunk {seq}: {u32(env, count_at)} message indexes expected, {len(indexes)} found",
        )

    if env[:NONCE_BYTES] != chunk_nonce(seq):
        found = struct.unpack_from(">Q", env, 4)[0]
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_SEQUENCE,
            f"chunk {seq}: it says it is chunk {found}: chunks missing or out of order",
        )
    aad = chunk_aad(
        seq,
        start,
        end,
        uncompressed,
        len(indexes),
        description_digest,
        b"".join(record_bytes(OP_MESSAGE_INDEX, c) for c in indexes),
    )
    try:
        plain = gcm_open(
            cek,
            env[:NONCE_BYTES],
            env[NONCE_BYTES:NONCE_BYTES + uncompressed + TAG_BYTES],
            aad,
        )
    except GcmAuthError:
        raise _ChunkFailure(
            ErrorCode.ERR_MCAP_CHUNK_AUTH,
            f"chunk {seq}: authentication failed: the chunk, its message indexes or a "
            "description record (header, key record, schema, channel) was changed",
        ) from None
    plain_crc = crc32(plain)
    _check_messages(plain, indexes, seq)
    return start, end, uncompressed, plain_crc, plain


def _chunk_tag(content: bytes) -> bytes:
    """The recorded GCM tag of a chunk, as robocap.auth covers it; b"" when unreadable."""
    if len(content) < 32:
        return b""
    try:
        uncompressed = u64(content, 16)
        _, p = string_at(content, 28)
        records_size = u64(content, p)
    except (RobocapError, struct.error):
        return b""
    env_start = p + 8
    if records_size < ENVELOPE_OVERHEAD_V2 or env_start + records_size > len(content):
        return b""
    tag_at = env_start + NONCE_BYTES + uncompressed
    if tag_at + TAG_BYTES > env_start + records_size:
        return b""
    return content[tag_at:tag_at + TAG_BYTES]


def decrypt_mcap_stream(
    src_path: Path,
    dst: BinaryIO,
    cek: bytes,
    key_record: McapKeyRecord,
    *,
    skip_bad: bool = False,
    allow_unauthenticated_tail: bool = False,
    progress: Callable[[int], None] | None = None,
) -> McapStreamResult:
    """Decrypt src_path into dst with a known CEK, checking every authentication.

    The output is the standard MCAP the device would have written without a
    key: plain chunks, no robocap.encryption / robocap.auth, a rebuilt summary.
    progress, if given, is called with the number of input bytes processed so
    far: after each chunk, and with the file size once everything is checked.
    """
    src_path = Path(src_path)
    if len(cek) != CEK_BYTES:
        raise RobocapError(ErrorCode.ERR_CENC_CEKA_LENGTH, f"CEK must be {CEK_BYTES} bytes")
    size = src_path.stat().st_size

    out = _Output(dst)
    schemas: list[bytes] = []
    channels: list[bytes] = []
    chunk_indexes: list[tuple] = []
    attachment_indexes: list[tuple] = []
    metadata_indexes: list[tuple] = []
    channel_counts: dict[int, int] = {}
    message_count = 0
    start_time: int | None = None
    end_time: int | None = None
    seq = 0
    skipped = 0
    skipped_details: list[str] = []
    tags = bytearray()
    closing = bytearray()
    description = None
    auth_checked = False
    repaired = False
    pending_chunk: bytes | None = None
    pending_indexes: list[bytes] = []

    def finish_chunk() -> None:
        nonlocal pending_chunk, pending_indexes, seq, skipped
        nonlocal message_count, start_time, end_time
        content, indexes = pending_chunk, pending_indexes
        pending_chunk, pending_indexes = None, []
        tags.extend(_chunk_tag(content))
        try:
            start, end, _, plain_crc, plain = _open_chunk(
                content,
                indexes,
                seq,
                scheme=key_record.scheme,
                cek=cek,
                description_digest=description.digest(),
            )
        except _ChunkFailure as failure:
            if not skip_bad:
                raise RobocapError(failure.code, failure.message) from None
            logger.warning("%s: skipping %s", src_path, failure.message)
            skipped_details.append(failure.message)
            skipped += 1
            seq += 1
            return
        seq += 1
        chunk = (
            struct.pack("<QQQI", start, end, len(plain), plain_crc)
            + put_string("")
            + struct.pack("<Q", len(plain))
            + plain
        )
        chunk_rec = record_bytes(OP_CHUNK, chunk)
        chunk_at = out.emit(chunk_rec)
        index_offsets: dict[int, int] = {}
        index_bytes = 0
        for content_i in indexes:
            rec = record_bytes(OP_MESSAGE_INDEX, content_i)
            channel = u16(content_i, 0)
            index_offsets[channel] = out.emit(rec)
            index_bytes += len(rec)
            for e in range(u32(content_i, 2) // 16):
                log_time = u64(content_i, 6 + 16 * e)
                channel_counts[channel] = channel_counts.get(channel, 0) + 1
                message_count += 1
                start_time = log_time if start_time is None else min(start_time, log_time)
                end_time = log_time if end_time is None else max(end_time, log_time)
        chunk_indexes.append(
            (start, end, chunk_at, len(chunk_rec), index_offsets, index_bytes, len(plain))
        )

    with src_path.open("rb") as f:
        heads = iter_record_heads(f, size)
        first = next(heads, None)
        if first is None or first.opcode != OP_HEADER:
            raise RobocapError(ErrorCode.ERR_MCAP_FORMAT, "no MCAP header")
        header = record_bytes(OP_HEADER, read_content(f, first))
        out.raw(MAGIC)
        out.raw(header)
        out.data_crc = crc32(MAGIC + header)
        # Header, key record, Schemas, Channels, in file order.
        description = hashlib.sha256(header)

        for head in heads:
            opcode = head.opcode
            if opcode == OP_MESSAGE_INDEX:
                if pending_chunk is None:
                    raise RobocapError(ErrorCode.ERR_MCAP_FORMAT, "message index without its chunk")
                pending_indexes.append(read_content(f, head))
                continue
            if pending_chunk is not None:
                finish_chunk()
                if progress is not None:
                    progress(head.offset)
            if opcode == OP_DATA_END:
                break
            if auth_checked:
                # The device writes robocap.auth last, right before Data End.
                # Anything after it is covered by no tag and must not reach an
                # output reported as authenticated.
                raise RobocapError(
                    ErrorCode.ERR_MCAP_TAIL_AUTH,
                    f"record {opcode} at offset {head.offset} follows robocap.auth: "
                    "records after the authentication record are not authenticated",
                )
            content = read_content(f, head)
            if opcode in (OP_SCHEMA, OP_CHANNEL):
                rec = record_bytes(opcode, content)
                (schemas if opcode == OP_SCHEMA else channels).append(rec)
                description.update(rec)
                out.emit(rec)
            elif opcode == OP_METADATA:
                name, p = string_at(content, 0)
                rec = record_bytes(opcode, content)
                if name == KEY_RECORD:
                    description.update(rec)
                    continue
                if name == AUTH_RECORD:
                    values, _ = string_map_at(content, p)
                    chunk_count = len(tags) // TAG_BYTES
                    if values.get("chunks") != str(chunk_count):
                        raise RobocapError(
                            ErrorCode.ERR_MCAP_TAIL_AUTH,
                            f"robocap.auth counts {values.get('chunks')} chunks, the file has "
                            f"{chunk_count}: chunks removed or added",
                        )
                    aad = tail_aad(
                        description.digest(),
                        chunk_count,
                        hashlib.sha256(bytes(tags)).digest(),
                        bytes(closing),
                    )
                    try:
                        gcm_open(cek, AUTH_NONCE, bytes.fromhex(values.get("tag", "")), aad)
                    except (GcmAuthError, ValueError):
                        raise RobocapError(
                            ErrorCode.ERR_MCAP_TAIL_AUTH,
                            "robocap.auth does not hold: metadata.json, robocap or the set "
                            "of chunks was changed",
                        ) from None
                    auth_checked = True
                    continue
                closing.extend(rec)
                metadata_indexes.append((out.emit(rec), len(rec), name))
            elif opcode == OP_ATTACHMENT:
                rec = record_bytes(opcode, content)
                closing.extend(rec)
                repaired = repaired or is_repaired_metadata_json(content)
                fields = parse_attachment(content)
                attachment_indexes.append(
                    (
                        out.emit(rec),
                        len(rec),
                        fields.log_time,
                        fields.create_time,
                        fields.data_size,
                        fields.name,
                        fields.media_type,
                    )
                )
            elif opcode == OP_CHUNK:
                pending_chunk = content
            elif opcode == OP_FOOTER:
                raise RobocapError(ErrorCode.ERR_MCAP_FORMAT, "footer before data end")
            else:
                raise RobocapError(
                    ErrorCode.ERR_MCAP_FORMAT,
                    f"unexpected record {opcode} in the data section",
                )
        if pending_chunk is not None:
            finish_chunk()
        # What follows Data End is the old summary: it is rebuilt, but the file must have been
        # closed, so read on to the footer (ERR_MCAP_UNCLOSED when there is none).
        for _ in heads:
            pass

    if skipped and not chunk_indexes:
        raise RobocapError(
            ErrorCode.ERR_MCAP_NO_CHUNK_DECRYPTED,
            "no chunk could be decrypted",
        )
    if auth_checked:
        verification = McapVerification.AUTHENTICATED
    elif repaired:
        verification = McapVerification.REPAIRED
    elif allow_unauthenticated_tail:
        verification = McapVerification.TAIL_UNAUTHENTICATED
    else:
        raise RobocapError(
            ErrorCode.ERR_MCAP_TAIL_MISSING,
            "no robocap.auth and not a repaired file: cut short or changed",
        )

    out.raw(record_bytes(OP_DATA_END, struct.pack("<I", out.data_crc)))
    if progress is not None:
        progress(size)
    _write_summary(
        out,
        schemas=schemas,
        channels=channels,
        chunk_indexes=chunk_indexes,
        attachment_indexes=attachment_indexes,
        metadata_indexes=metadata_indexes,
        channel_counts=channel_counts,
        message_count=message_count,
        start_time=start_time,
        end_time=end_time,
    )
    return McapStreamResult(
        scheme=key_record.scheme,
        chunks=len(chunk_indexes),
        skipped_chunks=skipped,
        messages=message_count,
        verification=verification,
        skipped_details=skipped_details,
    )


def _write_summary(
    out: _Output,
    *,
    schemas: list[bytes],
    channels: list[bytes],
    chunk_indexes: list[tuple],
    attachment_indexes: list[tuple],
    metadata_indexes: list[tuple],
    channel_counts: dict[int, int],
    message_count: int,
    start_time: int | None,
    end_time: int | None,
) -> None:
    """Summary, Summary Offsets, Footer and closing magic, as the device writes them."""
    counts = b"".join(struct.pack("<HQ", c, n) for c, n in sorted(channel_counts.items()))
    stats = struct.pack(
        "<QHIIIIQQ",
        message_count,
        len(schemas),
        len(channels),
        len(attachment_indexes),
        len(metadata_indexes),
        len(chunk_indexes),
        start_time or 0,
        end_time or 0,
    )
    stats += struct.pack("<I", len(counts)) + counts
    chunk_records = []
    for start, end, at, length, offsets, index_bytes, plain_size in chunk_indexes:
        packed = b"".join(struct.pack("<HQ", c, o) for c, o in sorted(offsets.items()))
        chunk_records.append(
            record_bytes(
                OP_CHUNK_INDEX,
                struct.pack("<QQQQ", start, end, at, length)
                + struct.pack("<I", len(packed))
                + packed
                + struct.pack("<Q", index_bytes)
                + put_string("")
                + struct.pack("<QQ", plain_size, plain_size),
            )
        )
    attachment_records = [
        record_bytes(
            OP_ATTACHMENT_INDEX,
            struct.pack("<QQQQQ", at, length, log_time, create_time, data_size)
            + put_string(name)
            + put_string(media_type),
        )
        for at, length, log_time, create_time, data_size, name, media_type in attachment_indexes
    ]
    metadata_records = [
        record_bytes(OP_METADATA_INDEX, struct.pack("<QQ", at, length) + put_string(name))
        for at, length, name in metadata_indexes
    ]

    summary_start = out.position
    summary = bytearray()
    offsets = bytearray()
    for opcode, group in (
        (OP_SCHEMA, schemas),
        (OP_CHANNEL, channels),
        (OP_STATISTICS, [record_bytes(OP_STATISTICS, stats)]),
        (OP_CHUNK_INDEX, chunk_records),
        (OP_ATTACHMENT_INDEX, attachment_records),
        (OP_METADATA_INDEX, metadata_records),
    ):
        if not group:
            continue
        group_start = summary_start + len(summary)
        for rec in group:
            summary += rec
        offsets += record_bytes(
            OP_SUMMARY_OFFSET,
            struct.pack("<BQQ", opcode, group_start, summary_start + len(summary) - group_start),
        )
    summary_offset_start = summary_start + len(summary)
    summary += offsets
    footer = struct.pack("<BQ", OP_FOOTER, 8 + 8 + 4) + struct.pack(
        "<QQ", summary_start, summary_offset_start
    )
    footer += struct.pack("<I", crc32(footer, crc32(bytes(summary))))
    out.raw(bytes(summary) + footer + MAGIC)


def verify_session_device_id_for_mcap(session_device_id: str, key_record: McapKeyRecord) -> None:
    """Bind decryption to one device: the session id must equal robocap_id."""
    sid = (session_device_id or "").strip()
    if not sid or not CUSTOMER_ID_PATTERN.match(sid) or sid != key_record.robocap_id:
        raise RobocapError(
            ErrorCode.ERR_DEVICE_BINDING_MISMATCH,
            "Session device id does not match the MCAP robocap_id",
        )


def output_mcap_path(mcap_path: Path, output_dir: Path) -> Path:
    return output_dir / mcap_path.name


def decrypt_mcap(
    mcap_path: Path,
    user_private_pem: bytes,
    output_dir: Path,
    *,
    sdk_root: Path | None = None,
    session_device_id: str | None = None,
    skip_bad: bool = False,
    allow_unauthenticated_tail: bool = False,
    progress: Callable[[int], None] | None = None,
) -> DecryptMcapResult:
    """Decrypt one encrypted MCAP with the vault keys of its robocap_id.

    The vault directory is the file's robocap_id; the CEK is unwrapped by
    trying each 2048-bit key version of it, as for CENC MP4.
    """
    mcap_path = Path(mcap_path)
    with mcap_path.open("rb") as f:
        key_record = find_key_record(f, mcap_path.stat().st_size)
    if key_record is None:
        raise RobocapError(
            ErrorCode.ERR_MCAP_NOT_ENCRYPTED,
            f"not an encrypted MCAP (no {KEY_RECORD} record): {mcap_path.name}",
        )
    if session_device_id is not None:
        verify_session_device_id_for_mcap(session_device_id, key_record)

    customer_id = key_record.robocap_id
    vault = KeyVault(sdk_root or DEFAULT_SDK_ROOT)
    if not vault.exists_customer(customer_id):
        raise RobocapError(
            ErrorCode.ERR_CUSTOMER_NOT_FOUND,
            f"Customer not found in vault: {customer_id}",
        )
    verified = verify_customer_private_key(customer_id, user_private_pem, key_vault=vault)
    logger.info(
        "Ownership verified for customer=%s matched_version=%s",
        customer_id,
        verified.matched_rsa_key_version,
    )
    trial = vault.trial_unwrap_cek(customer_id, key_record.cek_wrapped)

    ensure_private_dir(output_dir)
    out_path = output_mcap_path(mcap_path, output_dir)
    if out_path.resolve() == mcap_path.resolve():
        raise RobocapError(
            ErrorCode.ERR_VAULT_IO,
            "Output would overwrite the input file",
            detail={"path": str(out_path)},
        )

    fd, tmp_name = tempfile.mkstemp(dir=output_dir, prefix=".tmp_", suffix=".mcap")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as dst:
            stream = decrypt_mcap_stream(
                mcap_path,
                dst,
                trial.cek,
                key_record,
                skip_bad=skip_bad,
                allow_unauthenticated_tail=allow_unauthenticated_tail,
                progress=progress,
            )
        tmp_path.replace(out_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    result = DecryptMcapResult(
        output_path=out_path,
        customer_id=customer_id,
        rsa_key_version=trial.rsa_key_version,
        key_version=key_record.key_version,
        scheme=stream.scheme,
        chunks=stream.chunks,
        skipped_chunks=stream.skipped_chunks,
        messages=stream.messages,
        verification=stream.verification,
        skipped_details=stream.skipped_details,
    )
    logger.info(
        "Decrypted mcap=%s customer=%s rsa_version=%s output=%s verification=%s",
        mcap_path,
        customer_id,
        trial.rsa_key_version,
        out_path,
        result.verification.value,
    )
    return result
