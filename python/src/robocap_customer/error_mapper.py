from __future__ import annotations

from robocap_decryption_sdk.errors import ErrorCode, RobocapError

MSG_VAULT_BAD = "Key vault not found or invalid."
MSG_VAULT_NOT_WRITABLE = "Key vault directory is not writable."
MSG_BUNDLE_MISSING = (
    "Key bundle is missing required files "
    "(rsa_public_spki.pem and rsa_private_pkcs8.pem)."
)
MSG_INVALID_KEY = "Key files are invalid or not 2048-bit keys."
MSG_INVALID_CUSTOMER_ID = (
    "Customer ID is invalid. Use letters, numbers, underscore, or hyphen only."
)
MSG_USER_PRIVATE_REQUIRED = (
    "User private key PEM path is required when bundle has no user_private.pem."
)
MSG_DEVICE_PRIVATE_KEY_MISSING = (
    "User private key not found for this device ID. "
    "Re-import keys or place user_private.pem under vault/keys/{device_id}/."
)
MSG_IMPORT_CONFLICT = (
    "This key version already exists in the vault. Contact support."
)
MSG_IMPORT_FAILED = "Keys could not be imported into the vault."
MSG_GEN_CANCELLED = "Key generation cancelled."
MSG_GEN_FAILED = "Keys could not be generated."
MSG_CUSTOMER_NOT_FOUND = "Customer not found in key vault."
MSG_NO_VERSIONS = "No key versions found for this customer."
MSG_VERSION_NOT_FOUND = "Key version not found in vault."
MSG_DELETE_FAILED = "Key version could not be deleted."
MSG_OWNERSHIP = "Private key ownership check failed."
MSG_CORRUPT = "Encrypted file is corrupted or cannot be decrypted."
MSG_OUTPUT_PERM = "Output directory is not writable."
MSG_SKIP = "This file could not be decrypted and was skipped."
MSG_FFMPEG = "FFmpeg/ffprobe not found. Cannot decrypt CENC video."
MSG_CENC = "Video is missing CENC metadata or the key vault does not match."
MSG_PREFLIGHT_KEY = (
    "Key vault does not match this video. "
    "Confirm the device public key matches the keys imported into the vault."
)
MSG_DEVICE_BINDING_MISMATCH = (
    "Device ID does not match this video. "
    "For robocap videos use the MP4 deviceid tag; for robowrist videos use the host tag."
)
MSG_DB_COPY_FAILED = "Session files could not be copied to the output directory."
MSG_MCAP_TAMPERED = (
    "Recording failed verification: it was modified or parts of it are missing. "
    "It was not decrypted."
)
MSG_MCAP_DAMAGED = "Recording is damaged and cannot be decrypted."
MSG_MCAP_UNCLOSED = (
    "Recording was not closed properly. Let the device repair it, then copy it again."
)
MSG_MCAP_UNSUPPORTED = "Recording uses an encryption format this tool does not support."
MSG_MCAP_VERIFIED = "Verified: data, descriptions, metadata and completeness."
MSG_MCAP_REPAIRED = (
    "Decrypted a repaired recording: data verified; metadata and completeness could not be verified."
)

_OWNERSHIP_CODES = frozenset(
    {
        ErrorCode.ERR_CUSTOMER_NOT_FOUND,
        ErrorCode.ERR_KEY_OWNERSHIP_FAILED,
        ErrorCode.ERR_CUSTOMER_MISMATCH,
    }
)

_CORRUPT_CODES = frozenset(
    {
        ErrorCode.ERR_CENC_TAGS_MISSING,
        ErrorCode.ERR_CENC_CEKA_WRAP,
        ErrorCode.ERR_CENC_CEKA_LENGTH,
        ErrorCode.ERR_CENC_CUSTOMER_ID_INVALID,
        ErrorCode.ERR_CENC_DECRYPT_FAILED,
        ErrorCode.ERR_CENC_FFPROBE_FAILED,
    }
)

_FFMPEG_CODES = frozenset(
    {
        ErrorCode.ERR_FFMPEG_NOT_FOUND,
        ErrorCode.ERR_FFPROBE_NOT_FOUND,
    }
)

_MCAP_TAMPERED_CODES = frozenset(
    {
        ErrorCode.ERR_MCAP_CHUNK_AUTH,
        ErrorCode.ERR_MCAP_CHUNK_SEQUENCE,
        ErrorCode.ERR_MCAP_INDEX_MISMATCH,
        ErrorCode.ERR_MCAP_TAIL_AUTH,
        ErrorCode.ERR_MCAP_TAIL_MISSING,
    }
)

_MCAP_DAMAGED_CODES = frozenset(
    {
        ErrorCode.ERR_MCAP_FORMAT,
        ErrorCode.ERR_MCAP_NOT_ENCRYPTED,
        ErrorCode.ERR_MCAP_KEY_RECORD_INVALID,
        ErrorCode.ERR_MCAP_CHUNK_DAMAGED,
        ErrorCode.ERR_MCAP_NO_CHUNK_DECRYPTED,
    }
)

_CENC_KEY_CODES = frozenset(
    {
        ErrorCode.ERR_CENC_CEKA_TRIAL_FAILED,
    }
)


class CustomerFacingError(Exception):
    """Startup-level error with a customer-safe English message."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


_IMPORT_KEY_CODES = frozenset(
    {
        ErrorCode.ERR_INVALID_RSA_BITS,
        ErrorCode.ERR_RSA_IMPORT_INVALID,
    }
)


def to_delete_message(exc: BaseException) -> str:
    if isinstance(exc, CustomerFacingError):
        return exc.message
    if isinstance(exc, RobocapError):
        if exc.code == ErrorCode.ERR_CUSTOMER_NOT_FOUND:
            return MSG_CUSTOMER_NOT_FOUND
        if exc.code == ErrorCode.ERR_RSA_VERSION_MISSING:
            return MSG_VERSION_NOT_FOUND
        if exc.code == ErrorCode.ERR_VAULT_IO:
            return MSG_VAULT_NOT_WRITABLE
        return MSG_DELETE_FAILED
    if isinstance(exc, PermissionError):
        return MSG_VAULT_NOT_WRITABLE
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (13, 30):
        return MSG_VAULT_NOT_WRITABLE
    return MSG_DELETE_FAILED


def to_import_message(exc: BaseException) -> str:
    if isinstance(exc, CustomerFacingError):
        return exc.message
    if isinstance(exc, RobocapError):
        if exc.code == ErrorCode.ERR_CUSTOMER_ALREADY_EXISTS:
            return MSG_IMPORT_CONFLICT
        if exc.code in _IMPORT_KEY_CODES:
            return MSG_INVALID_KEY
        if exc.code == ErrorCode.ERR_VAULT_IO:
            return MSG_VAULT_NOT_WRITABLE
        return MSG_IMPORT_FAILED
    if isinstance(exc, PermissionError):
        return MSG_VAULT_NOT_WRITABLE
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (13, 30):
        return MSG_VAULT_NOT_WRITABLE
    return MSG_IMPORT_FAILED


def to_db_copy_message(exc: BaseException) -> str:
    if isinstance(exc, CustomerFacingError):
        return exc.message
    if isinstance(exc, PermissionError):
        return MSG_OUTPUT_PERM
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (13, 30):
        return MSG_OUTPUT_PERM
    return MSG_DB_COPY_FAILED


def to_message(exc: BaseException) -> str:
    if isinstance(exc, CustomerFacingError):
        return exc.message
    if isinstance(exc, RobocapError):
        if exc.code == ErrorCode.ERR_DEVICE_BINDING_MISMATCH:
            return MSG_DEVICE_BINDING_MISMATCH
        if exc.code in _OWNERSHIP_CODES:
            return MSG_OWNERSHIP
        if exc.code in _CORRUPT_CODES:
            return MSG_CORRUPT
        if exc.code in _FFMPEG_CODES:
            return MSG_FFMPEG
        if exc.code in _CENC_KEY_CODES:
            return MSG_CENC
        if exc.code in _MCAP_TAMPERED_CODES:
            return MSG_MCAP_TAMPERED
        if exc.code in _MCAP_DAMAGED_CODES:
            return MSG_MCAP_DAMAGED
        if exc.code == ErrorCode.ERR_MCAP_UNCLOSED:
            return MSG_MCAP_UNCLOSED
        if exc.code == ErrorCode.ERR_MCAP_SCHEME_UNSUPPORTED:
            return MSG_MCAP_UNSUPPORTED
        if exc.code == ErrorCode.ERR_VAULT_IO:
            return MSG_OUTPUT_PERM
        return MSG_SKIP
    if isinstance(exc, PermissionError):
        return MSG_OUTPUT_PERM
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (13, 30):
        return MSG_OUTPUT_PERM
    return MSG_SKIP
