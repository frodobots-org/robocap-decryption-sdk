"""Reading of encrypted Robocap MCAP recordings (spec/mcap-encryption.md).

Only the standard library is used here: listing what a file keeps in the clear
needs no key and no third-party package. Decryption lives in
services/decrypt_mcap.py.
"""

from __future__ import annotations

import base64
import binascii
import json
import struct
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from robocap_decryption_sdk.config import CUSTOMER_ID_PATTERN, RSA_2048_CIPHERTEXT_BYTES
from robocap_decryption_sdk.errors import ErrorCode, RobocapError

MAGIC = b"\x89MCAP0\r\n"
RECORD_PREFIX_BYTES = 9

OP_HEADER = 0x01
OP_FOOTER = 0x02
OP_SCHEMA = 0x03
OP_CHANNEL = 0x04
OP_MESSAGE = 0x05
OP_CHUNK = 0x06
OP_MESSAGE_INDEX = 0x07
OP_CHUNK_INDEX = 0x08
OP_ATTACHMENT = 0x09
OP_ATTACHMENT_INDEX = 0x0A
OP_STATISTICS = 0x0B
OP_METADATA = 0x0C
OP_METADATA_INDEX = 0x0D
OP_SUMMARY_OFFSET = 0x0E
OP_DATA_END = 0x0F

KEY_RECORD = "robocap.encryption"
AUTH_RECORD = "robocap.auth"

# Encrypted chunk envelope: nonce (12) | ciphertext (L) | tag (16) | index count u32 | CRC-32 u32
SCHEME_V2 = "robocap-mcap-aes128gcm/1"
CIPHER_V2 = "aes-128-gcm"
NONCE_BYTES = 12
TAG_BYTES = 16
ENVELOPE_OVERHEAD_V2 = NONCE_BYTES + TAG_BYTES + 4 + 4

SUPPORTED_SCHEMES = (SCHEME_V2,)

CHUNK_AAD_LABEL = b"robocap-mcap-chunk"
TAIL_AAD_LABEL = b"robocap-mcap-tail"
AUTH_NONCE = struct.pack(">IQ", 1, 0)

METADATA_JSON_NAME = "metadata.json"


def crc32(data: bytes, crc: int = 0) -> int:
    return zlib.crc32(data, crc) & 0xFFFFFFFF


def u16(data: bytes, pos: int) -> int:
    return struct.unpack_from("<H", data, pos)[0]


def u32(data: bytes, pos: int) -> int:
    return struct.unpack_from("<I", data, pos)[0]


def u64(data: bytes, pos: int) -> int:
    return struct.unpack_from("<Q", data, pos)[0]


def _format_error(message: str) -> RobocapError:
    return RobocapError(ErrorCode.ERR_MCAP_FORMAT, message)


def string_at(data: bytes, pos: int) -> tuple[str, int]:
    if pos + 4 > len(data):
        raise _format_error("string length runs past its record")
    n = u32(data, pos)
    end = pos + 4 + n
    if end > len(data):
        raise _format_error("string runs past its record")
    try:
        return data[pos + 4:end].decode("utf-8"), end
    except UnicodeDecodeError as exc:
        raise _format_error("string is not UTF-8") from exc


def string_map_at(data: bytes, pos: int) -> tuple[dict[str, str], int]:
    if pos + 4 > len(data):
        raise _format_error("map length runs past its record")
    n = u32(data, pos)
    pos += 4
    end = pos + n
    if end > len(data):
        raise _format_error("map runs past its record")
    out: dict[str, str] = {}
    while pos < end:
        key, pos = string_at(data, pos)
        value, pos = string_at(data, pos)
        out[key] = value
    return out, end


def put_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def record_bytes(opcode: int, content: bytes) -> bytes:
    """A whole MCAP record: opcode, u64 length, content."""
    return struct.pack("<BQ", opcode, len(content)) + content


@dataclass(frozen=True)
class RecordHead:
    opcode: int
    offset: int
    length: int

    @property
    def content_offset(self) -> int:
        return self.offset + RECORD_PREFIX_BYTES


def iter_record_heads(
    f: BinaryIO,
    file_size: int,
    *,
    unclosed_ok: bool = False,
) -> Iterator[RecordHead]:
    """Each record after the magic, up to and including the footer.

    The file is positioned at the record's content when it is yielded; the
    caller may read any part of it. Without a footer the file was never closed
    (an unrepaired .mcap.part): that raises ERR_MCAP_UNCLOSED, or with
    unclosed_ok ends quietly at the last whole record.
    """
    f.seek(0)
    if f.read(len(MAGIC)) != MAGIC:
        raise _format_error("not an MCAP file")
    pos = len(MAGIC)
    while pos + RECORD_PREFIX_BYTES <= file_size:
        f.seek(pos)
        opcode, length = struct.unpack("<BQ", f.read(RECORD_PREFIX_BYTES))
        body = pos + RECORD_PREFIX_BYTES
        if body + length > file_size:
            if unclosed_ok:
                return
            raise RobocapError(
                ErrorCode.ERR_MCAP_UNCLOSED,
                f"record at offset {pos} is cut off: the file was not closed",
            )
        yield RecordHead(opcode, pos, length)
        if opcode == OP_FOOTER:
            return
        pos = body + length
    if not unclosed_ok:
        raise RobocapError(
            ErrorCode.ERR_MCAP_UNCLOSED,
            "no footer: the file was not closed; let the device repair it first",
        )


def read_content(f: BinaryIO, head: RecordHead) -> bytes:
    f.seek(head.content_offset)
    data = f.read(head.length)
    if len(data) != head.length:
        raise _format_error(f"record at offset {head.offset} is cut off")
    return data


def metadata_name(content: bytes) -> str:
    return string_at(content, 0)[0]


@dataclass(frozen=True)
class McapKeyRecord:
    """The plain robocap.encryption Metadata record of an encrypted file."""

    scheme: str
    robocap_id: str
    key_version: str
    cek_wrapped_b64: str

    @property
    def cek_wrapped(self) -> bytes:
        try:
            raw = base64.b64decode(self.cek_wrapped_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise RobocapError(
                ErrorCode.ERR_MCAP_KEY_RECORD_INVALID,
                "cek_wrapped_b64 is not valid Base64",
            ) from exc
        if len(raw) != RSA_2048_CIPHERTEXT_BYTES:
            raise RobocapError(
                ErrorCode.ERR_MCAP_KEY_RECORD_INVALID,
                f"wrapped CEK has {len(raw)} bytes, expected {RSA_2048_CIPHERTEXT_BYTES}",
            )
        return raw


def parse_key_record(values: dict[str, str]) -> McapKeyRecord:
    scheme = values.get("scheme", "")
    if scheme not in SUPPORTED_SCHEMES:
        raise RobocapError(
            ErrorCode.ERR_MCAP_SCHEME_UNSUPPORTED,
            f"unsupported MCAP encryption scheme {scheme!r}",
        )
    robocap_id = values.get("robocap_id", "").strip()
    if not robocap_id or not CUSTOMER_ID_PATTERN.match(robocap_id):
        raise RobocapError(
            ErrorCode.ERR_MCAP_KEY_RECORD_INVALID,
            f"robocap_id {robocap_id!r} is missing or invalid",
        )
    cek_wrapped_b64 = values.get("cek_wrapped_b64", "")
    if not cek_wrapped_b64:
        raise RobocapError(
            ErrorCode.ERR_MCAP_KEY_RECORD_INVALID,
            "cek_wrapped_b64 is missing",
        )
    return McapKeyRecord(
        scheme=scheme,
        robocap_id=robocap_id,
        key_version=values.get("key_version", ""),
        cek_wrapped_b64=cek_wrapped_b64,
    )


def find_key_record(f: BinaryIO, file_size: int, *, unclosed_ok: bool = False) -> McapKeyRecord | None:
    """The robocap.encryption record, or None for a plain MCAP."""
    for head in iter_record_heads(f, file_size, unclosed_ok=unclosed_ok):
        if head.opcode == OP_METADATA:
            content = read_content(f, head)
            name, pos = string_at(content, 0)
            if name == KEY_RECORD:
                values, _ = string_map_at(content, pos)
                return parse_key_record(values)
    return None


def load_mcap_key_record(path: Path) -> McapKeyRecord:
    """robocap.encryption of a closed encrypted MCAP; ERR_MCAP_NOT_ENCRYPTED for a plain one."""
    path = Path(path)
    with path.open("rb") as f:
        key_record = find_key_record(f, path.stat().st_size)
    if key_record is None:
        raise RobocapError(
            ErrorCode.ERR_MCAP_NOT_ENCRYPTED,
            f"not an encrypted MCAP (no {KEY_RECORD} record): {path.name}",
        )
    return key_record


def has_mcap_encryption(path: Path) -> bool:
    """True when the file is an MCAP that carries robocap.encryption.

    The device writes the key record right after the Header, so only the
    first records are read.
    """
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            for index, head in enumerate(iter_record_heads(f, size, unclosed_ok=True)):
                if index >= 4:
                    return False
                if head.opcode == OP_METADATA:
                    content = read_content(f, head)
                    if metadata_name(content) == KEY_RECORD:
                        return True
    except (OSError, RobocapError, struct.error):
        return False
    return False


def chunk_nonce(seq: int) -> bytes:
    return struct.pack(">IQ", 0, seq)


def chunk_aad(
    seq: int,
    start: int,
    end: int,
    uncompressed: int,
    index_count: int,
    description_digest: bytes,
    index_records: bytes,
) -> bytes:
    return (
        CHUNK_AAD_LABEL
        + struct.pack(">Q", seq)
        + struct.pack("<QQQI", start, end, uncompressed, index_count)
        + description_digest
        + index_records
    )


def tail_aad(
    description_digest: bytes,
    chunk_count: int,
    tags_digest: bytes,
    closing_records: bytes,
) -> bytes:
    return (
        TAIL_AAD_LABEL
        + description_digest
        + struct.pack("<Q", chunk_count)
        + tags_digest
        + closing_records
    )


@dataclass(frozen=True)
class AttachmentFields:
    log_time: int
    create_time: int
    name: str
    media_type: str
    data_offset: int
    data_size: int


def parse_attachment(content: bytes) -> AttachmentFields:
    if len(content) < 16:
        raise _format_error("attachment record is too short")
    log_time, create_time = struct.unpack_from("<QQ", content, 0)
    name, pos = string_at(content, 16)
    media_type, pos = string_at(content, pos)
    if pos + 8 > len(content):
        raise _format_error("attachment data length runs past its record")
    size = u64(content, pos)
    if pos + 8 + size > len(content):
        raise _format_error("attachment data runs past its record")
    return AttachmentFields(log_time, create_time, name, media_type, pos + 8, size)


def is_repaired_metadata_json(content: bytes) -> bool:
    """metadata.json of a file repaired at boot says so; this claim is not authenticated."""
    try:
        fields = parse_attachment(content)
    except RobocapError:
        return False
    if fields.name != METADATA_JSON_NAME:
        return False
    body = content[fields.data_offset:fields.data_offset + fields.data_size]
    try:
        meta = json.loads(body)
        return bool(meta["supplemental"]["robocap"]["repair"]["interrupted"])
    except (ValueError, KeyError, TypeError):
        return False


@dataclass
class McapAttachmentInfo:
    name: str
    media_type: str
    size: int


@dataclass
class McapInfo:
    """What an MCAP file keeps in the clear. Nothing here is authenticated."""

    path: Path
    encrypted: bool
    closed: bool
    header_profile: str
    header_library: str
    chunks: int
    encrypted_chunks: int
    messages: int
    scheme: str | None = None
    robocap_id: str | None = None
    key_version: str | None = None
    cek_wrapped_b64: str | None = None
    auth_present: bool = False
    auth_chunks: str | None = None
    metadata: dict[str, dict[str, str]] = field(default_factory=dict)
    attachments: list[McapAttachmentInfo] = field(default_factory=list)
    metadata_json: bytes | None = None

    def to_dict(self, *, show_wrapped_cek: bool = False) -> dict:
        out: dict = {
            "path": str(self.path),
            "encrypted": self.encrypted,
            "closed": self.closed,
            "header": {"profile": self.header_profile, "library": self.header_library},
            "chunks": self.chunks,
            "encrypted_chunks": self.encrypted_chunks,
            "messages": self.messages,
            "metadata": self.metadata,
            "attachments": [
                {"name": a.name, "media_type": a.media_type, "size": a.size}
                for a in self.attachments
            ],
        }
        if self.encrypted:
            out["encryption"] = {
                "scheme": self.scheme,
                "robocap_id": self.robocap_id,
                "key_version": self.key_version,
                "cek_wrapped_b64_length": len(self.cek_wrapped_b64 or ""),
            }
            if show_wrapped_cek:
                out["encryption"]["cek_wrapped_b64"] = self.cek_wrapped_b64
            out["auth"] = {"present": self.auth_present, "chunks": self.auth_chunks}
        if self.metadata_json is not None:
            try:
                out["metadata_json"] = json.loads(self.metadata_json)
            except ValueError:
                out["metadata_json"] = None
        return out


def mcap_info(path: Path) -> McapInfo:
    """List the clear parts of an MCAP (encrypted or not) without any key.

    Also reads an unrepaired .mcap.part, up to its last whole record. No
    authentication happens here: that needs the CEK, so it is part of
    decryption.
    """
    path = Path(path)
    size = path.stat().st_size
    header: tuple[str, str] | None = None
    key_values: dict[str, str] | None = None
    auth_values: dict[str, str] | None = None
    metadata: dict[str, dict[str, str]] = {}
    attachments: list[McapAttachmentInfo] = []
    metadata_json: bytes | None = None
    chunks = encrypted_chunks = messages = 0
    closed = False

    with path.open("rb") as f:
        for head in iter_record_heads(f, size, unclosed_ok=True):
            if head.opcode == OP_HEADER:
                content = read_content(f, head)
                profile, pos = string_at(content, 0)
                library, _ = string_at(content, pos)
                header = (profile, library)
            elif head.opcode == OP_METADATA:
                content = read_content(f, head)
                name, pos = string_at(content, 0)
                values, _ = string_map_at(content, pos)
                if name == KEY_RECORD:
                    key_values = values
                elif name == AUTH_RECORD:
                    auth_values = values
                else:
                    metadata[name] = values
            elif head.opcode == OP_ATTACHMENT:
                content = read_content(f, head)
                fields = parse_attachment(content)
                attachments.append(
                    McapAttachmentInfo(fields.name, fields.media_type, fields.data_size)
                )
                if fields.name == METADATA_JSON_NAME and metadata_json is None:
                    metadata_json = content[
                        fields.data_offset:fields.data_offset + fields.data_size
                    ]
            elif head.opcode == OP_CHUNK:
                chunks += 1
                f.seek(head.content_offset)
                prefix = f.read(min(head.length, 28 + 4 + 64))
                compression, _ = string_at(prefix, 28)
                if compression == CIPHER_V2:
                    encrypted_chunks += 1
            elif head.opcode == OP_MESSAGE_INDEX:
                f.seek(head.content_offset)
                prefix = f.read(min(head.length, 6))
                if len(prefix) == 6:
                    messages += u32(prefix, 2) // 16
            elif head.opcode == OP_FOOTER:
                closed = True

    if header is None:
        raise _format_error("no MCAP header")

    info = McapInfo(
        path=path,
        encrypted=key_values is not None,
        closed=closed,
        header_profile=header[0],
        header_library=header[1],
        chunks=chunks,
        encrypted_chunks=encrypted_chunks,
        messages=messages,
        metadata=metadata,
        attachments=attachments,
        metadata_json=metadata_json,
    )
    if key_values is not None:
        info.scheme = key_values.get("scheme")
        info.robocap_id = key_values.get("robocap_id")
        info.key_version = key_values.get("key_version")
        info.cek_wrapped_b64 = key_values.get("cek_wrapped_b64", "")
        info.auth_present = auth_values is not None
        info.auth_chunks = auth_values.get("chunks") if auth_values else None
    return info
