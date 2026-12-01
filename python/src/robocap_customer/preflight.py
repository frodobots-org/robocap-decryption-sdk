from __future__ import annotations

from pathlib import Path

from robocap_decryption_sdk.auth.ownership import verify_customer_private_key
from robocap_decryption_sdk.errors import ErrorCode, RobocapError
from robocap_decryption_sdk.io.mcap_enc import McapKeyRecord, load_mcap_key_record
from robocap_decryption_sdk.io.mp4_cenc import (
    CencMp4Metadata,
    load_cenc_metadata,
    verify_session_device_id_from_metadata,
)
from robocap_decryption_sdk.services.decrypt_mcap import verify_session_device_id_for_mcap
from robocap_decryption_sdk.vault.key_vault import KeyVault

from robocap_customer.error_mapper import (
    MSG_OWNERSHIP,
    MSG_PREFLIGHT_KEY,
    CustomerFacingError,
    to_message,
)


def preflight_cenc_metadata(
    meta: CencMp4Metadata,
    vault_root: Path,
    user_private_pem: bytes,
    *,
    session_device_id: str | None = None,
) -> None:
    """Validate that parsed CENC metadata is likely to decrypt successfully."""
    root = vault_root.expanduser().resolve()
    if session_device_id is not None:
        try:
            verify_session_device_id_from_metadata(session_device_id, meta)
        except RobocapError as exc:
            raise CustomerFacingError(to_message(exc)) from exc

    vault = KeyVault(root)
    if not vault.exists_customer(meta.customer_id):
        raise CustomerFacingError(MSG_OWNERSHIP)

    try:
        verify_customer_private_key(
            meta.customer_id,
            user_private_pem,
            key_vault=vault,
        )
    except RobocapError as exc:
        raise CustomerFacingError(to_message(exc)) from exc

    try:
        vault.trial_unwrap_cek(meta.customer_id, meta.cek_wrapped)
    except RobocapError as exc:
        if exc.code == ErrorCode.ERR_CENC_CEKA_TRIAL_FAILED:
            raise CustomerFacingError(MSG_PREFLIGHT_KEY) from exc
        raise CustomerFacingError(to_message(exc)) from exc


def preflight_cenc_mp4(
    mp4_path: Path,
    vault_root: Path,
    user_private_pem: bytes,
    *,
    session_device_id: str | None = None,
    ffprobe_executable: str | None = None,
) -> None:
    """Validate that a CENC file is likely to decrypt successfully."""
    mp4 = mp4_path.expanduser().resolve()

    try:
        meta = load_cenc_metadata(mp4, ffprobe_executable=ffprobe_executable)
    except RobocapError as exc:
        raise CustomerFacingError(to_message(exc)) from exc

    preflight_cenc_metadata(
        meta,
        vault_root,
        user_private_pem,
        session_device_id=session_device_id,
    )


def preflight_mcap(
    mcap_path: Path,
    vault_root: Path,
    user_private_pem: bytes,
    *,
    session_device_id: str | None = None,
) -> McapKeyRecord:
    """Validate that an encrypted MCAP is likely to decrypt; returns its key record.

    Only the key record is checked here (device binding, vault, ownership, CEK
    unwrap). Chunk and tail authentication happen while decrypting.
    """
    mcap = mcap_path.expanduser().resolve()
    try:
        key_record = load_mcap_key_record(mcap)
        if session_device_id is not None:
            verify_session_device_id_for_mcap(session_device_id, key_record)
    except RobocapError as exc:
        raise CustomerFacingError(to_message(exc)) from exc

    vault = KeyVault(vault_root.expanduser().resolve())
    if not vault.exists_customer(key_record.robocap_id):
        raise CustomerFacingError(MSG_OWNERSHIP)

    try:
        verify_customer_private_key(
            key_record.robocap_id,
            user_private_pem,
            key_vault=vault,
        )
    except RobocapError as exc:
        raise CustomerFacingError(to_message(exc)) from exc

    try:
        vault.trial_unwrap_cek(key_record.robocap_id, key_record.cek_wrapped)
    except RobocapError as exc:
        if exc.code == ErrorCode.ERR_CENC_CEKA_TRIAL_FAILED:
            raise CustomerFacingError(MSG_PREFLIGHT_KEY) from exc
        raise CustomerFacingError(to_message(exc)) from exc
    return key_record
