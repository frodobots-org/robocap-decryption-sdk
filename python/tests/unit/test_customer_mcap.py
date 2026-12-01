"""Customer batch decrypt of encrypted MCAP recordings next to MP4 files."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from robocap_customer.batch_decryptor import run_batch
from robocap_customer.conflict_resolver import FixedConflictResolver
from robocap_customer.error_mapper import (
    MSG_MCAP_REPAIRED,
    MSG_MCAP_TAMPERED,
    MSG_MCAP_UNCLOSED,
    MSG_MCAP_VERIFIED,
    MSG_OWNERSHIP,
    CustomerFacingError,
    to_message,
)
from robocap_customer.preflight import preflight_mcap
from robocap_customer.prompts import SessionInput, run_decrypt_session
from robocap_customer.scanner import scan_encrypted_mcap, scan_unrepaired_mcap
from robocap_decryption_sdk.errors import ErrorCode, RobocapError
from tests.helpers import generate_rsa_keypair
from tests.helpers_mcap import MCAP_DIR, VECTORS, MANIFEST, build_mcap_vault


@pytest.fixture
def mcap_vault(tmp_path: Path) -> Path:
    return build_mcap_vault(tmp_path / "vault")


def _copy(name: str, dest_dir: Path, as_name: str | None = None) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / (as_name or Path(name).name)
    shutil.copy2(MCAP_DIR / name, target)
    return target


def test_scan_encrypted_mcap(tmp_path: Path) -> None:
    session = tmp_path / "session"
    enc = _copy("closed.mcap", session / "seg", "dev_segment1.mcap")
    _copy("plain.mcap", session, "plain_segment.mcap")
    (session / "dev_segment2.mcap.part").write_bytes(b"\x89MCAP0\r\n")
    assert scan_encrypted_mcap(session) == [enc.resolve()]
    assert [p.name for p in scan_unrepaired_mcap(session)] == ["dev_segment2.mcap.part"]
    assert scan_encrypted_mcap(tmp_path / "missing") == []


def test_preflight_mcap_ok_and_wrong_user_key(mcap_vault: Path) -> None:
    user_pem = (VECTORS / MANIFEST["user_private_key"]).read_bytes()
    key = preflight_mcap(MCAP_DIR / "closed.mcap", mcap_vault, user_pem)
    assert key.robocap_id == MANIFEST["robocap_id"]

    _, stranger = generate_rsa_keypair()
    with pytest.raises(CustomerFacingError) as excinfo:
        preflight_mcap(MCAP_DIR / "closed.mcap", mcap_vault, stranger)
    assert excinfo.value.message == MSG_OWNERSHIP


def test_run_batch_mcap_reports_verification(mcap_vault: Path, tmp_path: Path) -> None:
    input_root = tmp_path / "in"
    ok = _copy("closed.mcap", input_root)
    repaired = _copy("repaired.mcap", input_root)
    tampered = _copy("tampered/metadata_json_changed.mcap", input_root)
    output_root = tmp_path / "out"
    progress: list[str] = []

    result = run_batch(
        [ok, repaired, tampered],
        vault_root=mcap_vault,
        private_pem=(VECTORS / MANIFEST["user_private_key"]).read_bytes(),
        input_root=input_root,
        output_root=output_root,
        conflict_resolver=FixedConflictResolver("overwrite"),
        progress_fn=lambda i, n, msg: progress.append(msg),
    )
    assert (result.succeeded, result.failed) == (2, 1)
    by_name = {o.mp4_path.name: o for o in result.outcomes}
    assert by_name["closed.mcap"].message == MSG_MCAP_VERIFIED
    assert by_name["repaired.mcap"].message == MSG_MCAP_REPAIRED
    assert by_name["metadata_json_changed.mcap"].status == "failed"
    assert by_name["metadata_json_changed.mcap"].message == MSG_MCAP_TAMPERED
    assert (output_root / "closed.mcap").read_bytes() == (MCAP_DIR / "plain.mcap").read_bytes()
    assert not (output_root / "metadata_json_changed.mcap").exists()
    assert f"closed.mcap: Done. {MSG_MCAP_VERIFIED}" in progress


def test_run_batch_mcap_parallel(mcap_vault: Path, tmp_path: Path) -> None:
    input_root = tmp_path / "in"
    paths = [_copy("closed.mcap", input_root, f"seg{i}.mcap") for i in range(3)]
    result = run_batch(
        paths,
        vault_root=mcap_vault,
        private_pem=(VECTORS / MANIFEST["user_private_key"]).read_bytes(),
        input_root=input_root,
        output_root=tmp_path / "out",
        conflict_resolver=FixedConflictResolver("overwrite"),
        max_workers=3,
        progress_fn=lambda *a: None,
    )
    assert result.succeeded == 3
    assert all(o.message == MSG_MCAP_VERIFIED for o in result.outcomes)


def test_run_decrypt_session_with_mcap(mcap_vault: Path, tmp_path: Path, capsys) -> None:
    input_root = tmp_path / "in"
    _copy("closed.mcap", input_root / "rec", "dev_segment1.mcap")
    _copy("repaired.mcap", input_root / "rec", "dev_segment2.mcap")
    (input_root / "rec" / "telemetry.db").write_bytes(b"db")
    (input_root / "rec" / "dev_segment3.mcap.part").write_bytes(b"\x89MCAP0\r\n")
    output_root = tmp_path / "out"
    output_root.mkdir()
    key_path = tmp_path / "user.pem"
    key_path.write_bytes((VECTORS / MANIFEST["user_private_key"]).read_bytes())

    result = run_decrypt_session(
        SessionInput(
            vault_root=mcap_vault,
            user_private_key_path=key_path,
            input_root=input_root,
            output_root=output_root,
        ),
        FixedConflictResolver("overwrite"),
    )
    assert (result.succeeded, result.failed) == (2, 0)
    assert (output_root / "rec" / "dev_segment1.mcap").read_bytes() == (MCAP_DIR / "plain.mcap").read_bytes()
    assert (output_root / "rec" / "telemetry.db").read_bytes() == b"db"
    out = capsys.readouterr().out
    assert "0 encrypted MP4 file(s), 2 encrypted MCAP file(s)" in out
    assert "Ignoring 1 unfinished recording(s) (.mcap.part)" in out
    assert "MCAP verification:" in out
    assert f"dev_segment2.mcap: {MSG_MCAP_REPAIRED}" in out


def test_mcap_error_messages_are_customer_safe() -> None:
    assert to_message(RobocapError(ErrorCode.ERR_MCAP_CHUNK_AUTH, "x")) == MSG_MCAP_TAMPERED
    assert to_message(RobocapError(ErrorCode.ERR_MCAP_TAIL_MISSING, "x")) == MSG_MCAP_TAMPERED
    assert to_message(RobocapError(ErrorCode.ERR_MCAP_UNCLOSED, "x")) == MSG_MCAP_UNCLOSED
