"""Encrypted MCAP decrypt and verification against the shared test-vectors/mcap fixtures."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest
from click.testing import CliRunner

from robocap_decryption_sdk import (
    ErrorCode,
    McapVerification,
    RobocapError,
    decrypt_mcap,
    has_mcap_encryption,
    load_mcap_key_record,
    mcap_info,
)
from robocap_decryption_sdk.cli.main import cli
from tests.helpers import generate_rsa_keypair
from tests.helpers_mcap import (
    MANIFEST,
    MCAP_DIR,
    OTHER_KEY_DIR,
    ROBOCAP_ID,
    VECTORS,
    build_mcap_vault,
    fixture_user_private_pem,
    import_key_dir,
)


@pytest.fixture
def mcap_vault(tmp_path: Path) -> Path:
    return build_mcap_vault(tmp_path / "vault")


@pytest.fixture
def user_private_pem() -> bytes:
    return fixture_user_private_pem()


def _case_id(case: dict) -> str:
    opts = "+".join(sorted(case["options"])) or "default"
    return f"{case['file']}[{opts}]"


@pytest.mark.parametrize("case", MANIFEST["cases"], ids=_case_id)
def test_manifest_case(case: dict, mcap_vault: Path, user_private_pem: bytes, tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    src = MCAP_DIR / case["file"]
    if case["expect"] == "error":
        with pytest.raises(RobocapError) as excinfo:
            decrypt_mcap(src, user_private_pem, out_dir, sdk_root=mcap_vault, **case["options"])
        assert excinfo.value.code.name == case["error"]
        assert not (out_dir / src.name).exists()
        if out_dir.exists():
            assert not list(out_dir.glob(".tmp_*")), "temporary output left behind"
        return

    result = decrypt_mcap(src, user_private_pem, out_dir, sdk_root=mcap_vault, **case["options"])
    assert result.output_path == out_dir / src.name
    assert result.output_path.read_bytes() == (MCAP_DIR / case["plain"]).read_bytes()
    assert result.verification.value == case["verification"]
    assert result.customer_id == ROBOCAP_ID
    assert result.key_version == MANIFEST["key_version"]
    assert result.rsa_key_version == 2  # found by trial unwrap, not by key_version
    for key, value in case["expected"].items():
        assert getattr(result, key) == value
    assert result.complete == (result.skipped_chunks == 0)
    assert not list(out_dir.glob(".tmp_*"))


def test_skip_bad_reports_incomplete_output(mcap_vault: Path, user_private_pem: bytes, tmp_path: Path) -> None:
    result = decrypt_mcap(
        MCAP_DIR / "tampered" / "chunk_ciphertext_changed.mcap",
        user_private_pem,
        tmp_path,
        sdk_root=mcap_vault,
        skip_bad=True,
    )
    assert not result.complete
    assert result.skipped_details and "chunk 1" in result.skipped_details[0]
    assert result.verification_text().startswith("INCOMPLETE OUTPUT: 1 chunk(s)")


def test_wrong_user_private_key_fails_ownership(mcap_vault: Path, tmp_path: Path) -> None:
    _, stranger = generate_rsa_keypair()
    with pytest.raises(RobocapError) as excinfo:
        decrypt_mcap(MCAP_DIR / "closed.mcap", stranger, tmp_path, sdk_root=mcap_vault)
    assert excinfo.value.code == ErrorCode.ERR_KEY_OWNERSHIP_FAILED


def test_vault_without_the_file_key_fails_trial_unwrap(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    import_key_dir(root, ROBOCAP_ID, 1, OTHER_KEY_DIR)
    with pytest.raises(RobocapError) as excinfo:
        decrypt_mcap(
            MCAP_DIR / "closed.mcap",
            (OTHER_KEY_DIR / "user_private.pem").read_bytes(),
            tmp_path / "out",
            sdk_root=root,
        )
    assert excinfo.value.code == ErrorCode.ERR_CENC_CEKA_TRIAL_FAILED


def test_unknown_robocap_id_is_customer_not_found(tmp_path: Path, user_private_pem: bytes) -> None:
    with pytest.raises(RobocapError) as excinfo:
        decrypt_mcap(MCAP_DIR / "closed.mcap", user_private_pem, tmp_path / "out",
                     sdk_root=tmp_path / "empty-vault")
    assert excinfo.value.code == ErrorCode.ERR_CUSTOMER_NOT_FOUND


def test_session_device_binding(mcap_vault: Path, user_private_pem: bytes, tmp_path: Path) -> None:
    ok = decrypt_mcap(MCAP_DIR / "closed.mcap", user_private_pem, tmp_path / "a",
                      sdk_root=mcap_vault, session_device_id=f" {ROBOCAP_ID} ")
    assert ok.verification is McapVerification.AUTHENTICATED
    with pytest.raises(RobocapError) as excinfo:
        decrypt_mcap(MCAP_DIR / "closed.mcap", user_private_pem, tmp_path / "b",
                     sdk_root=mcap_vault, session_device_id="another_device")
    assert excinfo.value.code == ErrorCode.ERR_DEVICE_BINDING_MISMATCH


def test_refuses_to_overwrite_input(mcap_vault: Path, user_private_pem: bytes, tmp_path: Path) -> None:
    src = tmp_path / "closed.mcap"
    src.write_bytes((MCAP_DIR / "closed.mcap").read_bytes())
    with pytest.raises(RobocapError) as excinfo:
        decrypt_mcap(src, user_private_pem, tmp_path, sdk_root=mcap_vault)
    assert excinfo.value.code == ErrorCode.ERR_VAULT_IO
    assert src.read_bytes() == (MCAP_DIR / "closed.mcap").read_bytes()


def test_mcap_info_needs_no_key() -> None:
    info = mcap_info(MCAP_DIR / "closed.mcap")
    assert info.encrypted and info.closed
    assert info.scheme == "robocap-mcap-aes128gcm/1"
    assert info.robocap_id == ROBOCAP_ID
    assert info.key_version == MANIFEST["key_version"]
    assert info.auth_present and info.auth_chunks == "4"
    assert (info.chunks, info.encrypted_chunks, info.messages) == (4, 4, 24)
    assert info.metadata["robocap"]["segment"] == "1"
    assert json.loads(info.metadata_json)["recording_metadata"]["task"] == "fixture"
    data = info.to_dict()
    assert "cek_wrapped_b64" not in data["encryption"]
    assert data["encryption"]["cek_wrapped_b64_length"] == 344
    assert info.to_dict(show_wrapped_cek=True)["encryption"]["cek_wrapped_b64"] == info.cek_wrapped_b64


def test_mcap_info_plain_and_unclosed() -> None:
    plain = mcap_info(MCAP_DIR / "plain.mcap")
    assert not plain.encrypted and plain.closed and plain.encrypted_chunks == 0
    assert "encryption" not in plain.to_dict()
    unclosed = mcap_info(MCAP_DIR / "tampered" / "unclosed.mcap")
    assert unclosed.encrypted and not unclosed.closed


def test_has_mcap_encryption(tmp_path: Path) -> None:
    assert has_mcap_encryption(MCAP_DIR / "closed.mcap")
    assert has_mcap_encryption(MCAP_DIR / "tampered" / "unknown_scheme.mcap")
    assert not has_mcap_encryption(MCAP_DIR / "plain.mcap")
    junk = tmp_path / "junk.mcap"
    junk.write_bytes(b"not an mcap")
    assert not has_mcap_encryption(junk)


def test_records_after_auth_are_refused(mcap_vault: Path, user_private_pem: bytes, tmp_path: Path) -> None:
    """Nothing but Data End may follow robocap.auth: such records are covered by no tag."""
    for name in ("metadata_after_auth", "attachment_after_auth", "channel_after_auth", "auth_duplicated"):
        with pytest.raises(RobocapError) as excinfo:
            decrypt_mcap(MCAP_DIR / "tampered" / f"{name}.mcap", user_private_pem, tmp_path / name,
                         sdk_root=mcap_vault)
        assert excinfo.value.code == ErrorCode.ERR_MCAP_TAIL_AUTH, name
        assert "follows robocap.auth" in excinfo.value.message
        assert not (tmp_path / name / f"{name}.mcap").exists()


def test_only_the_gcm_scheme_is_supported() -> None:
    from robocap_decryption_sdk.io.mcap_enc import parse_key_record

    good = {"robocap_id": ROBOCAP_ID, "key_version": "1", "cek_wrapped_b64": "AAAA"}
    assert parse_key_record({**good, "scheme": "robocap-mcap-aes128gcm/1"}).scheme == "robocap-mcap-aes128gcm/1"
    for scheme in ("robocap-mcap-aes128ctr/1", "robocap-mcap-aes128gcm/2", ""):
        with pytest.raises(RobocapError) as excinfo:
            parse_key_record({**good, "scheme": scheme})
        assert excinfo.value.code == ErrorCode.ERR_MCAP_SCHEME_UNSUPPORTED, scheme


def test_load_mcap_key_record() -> None:
    key = load_mcap_key_record(MCAP_DIR / "closed.mcap")
    assert key.robocap_id == ROBOCAP_ID and key.scheme == "robocap-mcap-aes128gcm/1"
    assert len(key.cek_wrapped) == 256
    with pytest.raises(RobocapError) as excinfo:
        load_mcap_key_record(MCAP_DIR / "plain.mcap")
    assert excinfo.value.code == ErrorCode.ERR_MCAP_NOT_ENCRYPTED


def test_cli_decrypt_mcap_and_info(mcap_vault: Path, tmp_path: Path) -> None:
    runner = CliRunner()
    key_path = VECTORS / MANIFEST["user_private_key"]
    result = runner.invoke(cli, [
        "decrypt-mcap",
        "--mcap-path", str(MCAP_DIR / "repaired.mcap"),
        "--private-key", str(key_path),
        "--output-dir", str(tmp_path / "out"),
        "--sdk-root", str(mcap_vault),
    ])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["verification"] == "repaired"
    assert data["complete"] is True
    assert (tmp_path / "out" / "repaired.mcap").read_bytes() == (MCAP_DIR / "plain_repaired.mcap").read_bytes()

    failed = runner.invoke(cli, [
        "decrypt-mcap",
        "--mcap-path", str(MCAP_DIR / "tampered" / "metadata_json_changed.mcap"),
        "--private-key", str(key_path),
        "--output-dir", str(tmp_path / "out2"),
        "--sdk-root", str(mcap_vault),
    ])
    assert failed.exit_code == 1
    assert json.loads(failed.stderr)["error"] == "ERR_MCAP_TAIL_AUTH"

    meta_out = tmp_path / "metadata.json"
    info = runner.invoke(cli, ["mcap-info", "--mcap-path", str(MCAP_DIR / "closed.mcap"),
                               "--metadata-out", str(meta_out)])
    assert info.exit_code == 0, info.output
    info_data = json.loads(info.output)
    assert info_data["encryption"]["robocap_id"] == ROBOCAP_ID
    assert json.loads(meta_out.read_text())["recording_metadata"]["task"] == "fixture"


def test_intermediate_values_match_the_sdk() -> None:
    """test-vectors/mcap/intermediate.json is what the SDK computes, step by step."""
    import hashlib

    from cryptography.hazmat.primitives import serialization

    from robocap_decryption_sdk.crypto.aes_mcap import gcm_open
    from robocap_decryption_sdk.crypto.rsa_oaep import unwrap_cek
    from robocap_decryption_sdk.io.mcap_enc import (
        AUTH_NONCE,
        AUTH_RECORD,
        KEY_RECORD,
        OP_ATTACHMENT,
        OP_CHANNEL,
        OP_CHUNK,
        OP_DATA_END,
        OP_HEADER,
        OP_MESSAGE_INDEX,
        OP_METADATA,
        OP_SCHEMA,
        TAG_BYTES,
        chunk_aad,
        chunk_nonce,
        iter_record_heads,
        metadata_name,
        read_content,
        record_bytes,
        string_at,
        tail_aad,
        u64,
    )

    intermediate = json.loads((MCAP_DIR / "intermediate.json").read_text())
    private_key = serialization.load_pem_private_key(
        (VECTORS / intermediate["private_key"]).read_bytes(), password=None
    )
    for name, expected in intermediate["files"].items():
        path = MCAP_DIR / name
        key = load_mcap_key_record(path)
        cek = unwrap_cek(key.cek_wrapped, private_key)
        assert cek.hex() == expected["cek_hex"], name

        with path.open("rb") as f:
            heads = list(iter_record_heads(f, path.stat().st_size))
            records = [(h, read_content(f, h)) for h in heads]
        digest = hashlib.sha256()
        described, chunks, tags, closing = [], [], b"", b""
        i = 0
        while i < len(records):
            head, content = records[i]
            if head.opcode == OP_DATA_END:
                break   # the summary after it repeats Schemas and Channels: not description records
            rec = record_bytes(head.opcode, content)
            is_desc = head.opcode in (OP_HEADER, OP_SCHEMA, OP_CHANNEL) or (
                head.opcode == OP_METADATA and metadata_name(content) == KEY_RECORD
            )
            if is_desc:
                digest.update(rec)
                described.append({"offset": head.offset, "sha256": hashlib.sha256(rec).hexdigest()})
            elif head.opcode == OP_CHUNK:
                indexes = []
                while i + 1 < len(records) and records[i + 1][0].opcode == OP_MESSAGE_INDEX:
                    i += 1
                    indexes.append(records[i][1])
                start, end, uncompressed = struct.unpack_from("<QQQ", content, 0)
                _, p = string_at(content, 28)
                env = content[p + 8:p + 8 + u64(content, p)]
                seq = len(chunks)
                aad = chunk_aad(seq, start, end, uncompressed, len(indexes), digest.digest(),
                                b"".join(record_bytes(OP_MESSAGE_INDEX, c) for c in indexes))
                tag = env[12 + uncompressed:12 + uncompressed + TAG_BYTES]
                plain = gcm_open(cek, env[:12], env[12:12 + uncompressed + TAG_BYTES], aad)
                chunks.append({"seq": seq, "nonce_hex": env[:12].hex(), "aad_hex": aad.hex(),
                               "description_digest_hex": digest.hexdigest(), "tag_hex": tag.hex(),
                               "plaintext_sha256": hashlib.sha256(plain).hexdigest()})
                assert env[:12] == chunk_nonce(seq)
                tags += tag
            elif head.opcode in (OP_ATTACHMENT, OP_METADATA):
                if head.opcode == OP_METADATA and metadata_name(content) == AUTH_RECORD:
                    aad = tail_aad(digest.digest(), len(chunks), hashlib.sha256(tags).digest(), closing)
                    assert expected["tail"]["aad_hex"] == aad.hex(), name
                    assert expected["tail"]["tags_sha256_hex"] == hashlib.sha256(tags).hexdigest()
                    gcm_open(cek, AUTH_NONCE, bytes.fromhex(expected["tail"]["tag_hex"]), aad)
                else:
                    closing += rec
            i += 1

        assert [{"offset": d["offset"], "sha256": d["sha256"]} for d in expected["description_records"]] == described
        assert expected["description_digest_final_hex"] == digest.hexdigest()
        for got, want in zip(chunks, expected["chunks"], strict=True):
            for field in got:
                assert got[field] == want[field], (name, got["seq"], field)
        if expected["tail"] is None:
            assert name == "repaired.mcap"
