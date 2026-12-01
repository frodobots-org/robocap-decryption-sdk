from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import click

from robocap_decryption_sdk.errors import ErrorCode, RobocapError
from robocap_decryption_sdk.io.mcap_enc import mcap_info
from robocap_decryption_sdk.models.key_meta import RsaKeyMeta
from robocap_decryption_sdk.services.decrypt_cenc import decrypt_cenc_mp4
from robocap_decryption_sdk.services.decrypt_mcap import decrypt_mcap
from robocap_decryption_sdk.services.rsa_delete import delete_rsa_key_version
from robocap_decryption_sdk.services.rsa_import import import_rsa_key_version


def _emit_json(data: dict) -> None:
    click.echo(json.dumps(data, default=str))


def _handle_error(exc: Exception) -> None:
    if isinstance(exc, RobocapError):
        click.echo(json.dumps(exc.to_dict()), err=True)
        sys.exit(1)
    raise exc


@click.group()
def cli() -> None:
    """Robocap CENC MP4 and encrypted MCAP decryption SDK."""


@cli.command("import-rsa")
@click.option("--customer-id", required=True)
@click.option("--public-key", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--private-key", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--rsa-key-version", type=int, required=True)
@click.option("--rsa-bits", type=click.Choice(["2048", "4096"]), default="2048")
@click.option("--device-id", default="")
@click.option("--effective-at", default=None, help="ISO8601; default now UTC")
@click.option("--sdk-root", type=click.Path(path_type=Path), default=None)
def cmd_import_rsa(
    customer_id: str,
    public_key: Path,
    private_key: Path,
    rsa_key_version: int,
    rsa_bits: str,
    device_id: str,
    effective_at: str | None,
    sdk_root: Path | None,
) -> None:
    """Import an RSA key pair into the vault for CENC CEK unwrap."""
    try:
        eff = (
            datetime.fromisoformat(effective_at.replace("Z", "+00:00"))
            if effective_at
            else datetime.now(timezone.utc)
        )
        meta = RsaKeyMeta(
            rsa_key_version=rsa_key_version,
            effective_at=eff,
            device_id=device_id or customer_id,
            rsa_bits=int(rsa_bits),
        )
        result = import_rsa_key_version(
            customer_id,
            public_key.read_bytes(),
            private_key.read_bytes(),
            meta,
            sdk_root=sdk_root,
        )
        _emit_json(
            {
                "status": "ok",
                "customer_id": result.customer_id,
                "rsa_key_version": result.rsa_key_version,
                "vault_rsa_dir": str(result.vault_rsa_dir),
            }
        )
    except Exception as exc:
        _handle_error(exc)


@cli.command("delete-rsa")
@click.option("--customer-id", required=True)
@click.option("--rsa-key-version", type=int, required=True)
@click.option("--sdk-root", type=click.Path(path_type=Path), default=None)
def cmd_delete_rsa(
    customer_id: str,
    rsa_key_version: int,
    sdk_root: Path | None,
) -> None:
    """Delete one RSA key version from the vault."""
    try:
        result = delete_rsa_key_version(
            customer_id,
            rsa_key_version,
            sdk_root=sdk_root,
        )
        _emit_json(
            {
                "status": "ok",
                "customer_id": result.customer_id,
                "rsa_key_version": rsa_key_version,
                "folder_name": result.folder_name,
            }
        )
    except Exception as exc:
        _handle_error(exc)


@cli.command("decrypt-cenc")
@click.option("--mp4-path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--private-key", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--output-dir", type=click.Path(path_type=Path), required=True)
@click.option("--sdk-root", type=click.Path(path_type=Path), default=None)
@click.option("--ffmpeg", "ffmpeg_executable", default=None, help="Path to ffmpeg")
@click.option("--ffprobe", "ffprobe_executable", default=None, help="Path to ffprobe")
def cmd_decrypt_cenc(
    mp4_path: Path,
    private_key: Path,
    output_dir: Path,
    sdk_root: Path | None,
    ffmpeg_executable: str | None,
    ffprobe_executable: str | None,
) -> None:
    """Decrypt a CENC MP4 (RSA-OAEP CEK unwrap + ffmpeg)."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        result = decrypt_cenc_mp4(
            mp4_path,
            private_key.read_bytes(),
            output_dir,
            sdk_root=sdk_root,
            ffmpeg_executable=ffmpeg_executable,
            ffprobe_executable=ffprobe_executable,
        )
        _emit_json(
            {
                "status": "ok",
                "output_path": str(result.output_path),
                "customer_id": result.customer_id,
                "rsa_key_version": result.rsa_key_version,
                "kid_hex": result.kid_hex,
            }
        )
    except Exception as exc:
        _handle_error(exc)


@cli.command("decrypt-mcap")
@click.option("--mcap-path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--private-key", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--output-dir", type=click.Path(path_type=Path), required=True)
@click.option("--sdk-root", type=click.Path(path_type=Path), default=None)
@click.option("--session-device-id", default=None, help="Refuse files of another robocap_id")
@click.option("--skip-bad", is_flag=True, help="Leave out damaged chunks instead of stopping")
@click.option(
    "--allow-unauthenticated-tail",
    is_flag=True,
    help="Decrypt a file without robocap.auth that is not marked as repaired",
)
def cmd_decrypt_mcap(
    mcap_path: Path,
    private_key: Path,
    output_dir: Path,
    sdk_root: Path | None,
    session_device_id: str | None,
    skip_bad: bool,
    allow_unauthenticated_tail: bool,
) -> None:
    """Decrypt and authenticate an encrypted MCAP (RSA-OAEP CEK unwrap + AES-128-GCM)."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        result = decrypt_mcap(
            mcap_path,
            private_key.read_bytes(),
            output_dir,
            sdk_root=sdk_root,
            session_device_id=session_device_id,
            skip_bad=skip_bad,
            allow_unauthenticated_tail=allow_unauthenticated_tail,
        )
        _emit_json(
            {
                "status": "ok",
                "output_path": str(result.output_path),
                "customer_id": result.customer_id,
                "rsa_key_version": result.rsa_key_version,
                "key_version": result.key_version,
                "scheme": result.scheme,
                "chunks": result.chunks,
                "skipped_chunks": result.skipped_chunks,
                "messages": result.messages,
                "complete": result.complete,
                "verification": result.verification.value,
                "verification_text": result.verification_text(),
            }
        )
    except Exception as exc:
        _handle_error(exc)


@cli.command("mcap-info")
@click.option("--mcap-path", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--metadata-out", type=click.Path(path_type=Path), default=None,
              help="Save the file's metadata.json here")
@click.option("--show-wrapped-cek", is_flag=True, help="Also print cek_wrapped_b64")
def cmd_mcap_info(
    mcap_path: Path,
    metadata_out: Path | None,
    show_wrapped_cek: bool,
) -> None:
    """Show what an MCAP keeps in the clear. Needs no key and authenticates nothing."""
    try:
        info = mcap_info(mcap_path)
        if metadata_out is not None:
            if info.metadata_json is None:
                raise RobocapError(ErrorCode.ERR_MCAP_FORMAT, "no metadata.json attachment to save")
            metadata_out.write_bytes(info.metadata_json)
        data = {"status": "ok", **info.to_dict(show_wrapped_cek=show_wrapped_cek)}
        if metadata_out is not None:
            data["metadata_out"] = str(metadata_out)
        _emit_json(data)
    except Exception as exc:
        _handle_error(exc)


if __name__ == "__main__":
    cli()
