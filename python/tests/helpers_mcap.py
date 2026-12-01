"""Shared encrypted-MCAP fixtures: test-vectors/mcap and a vault that opens them."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from robocap_decryption_sdk.models.key_meta import RsaKeyMeta
from robocap_decryption_sdk.services.rsa_import import import_rsa_key_version

REPO_ROOT = Path(__file__).resolve().parents[2]
VECTORS = REPO_ROOT / "test-vectors"
MCAP_DIR = VECTORS / "mcap"
MANIFEST = json.loads((MCAP_DIR / "manifest.json").read_text())
ROBOCAP_ID = MANIFEST["robocap_id"]
OTHER_KEY_DIR = VECTORS / "keys" / "frodobot_123_v3"


def import_key_dir(sdk_root: Path, customer_id: str, version: int, key_dir: Path) -> None:
    import_rsa_key_version(
        customer_id,
        (key_dir / "rsa_public_spki.pem").read_bytes(),
        (key_dir / "rsa_private_pkcs8.pem").read_bytes(),
        RsaKeyMeta(
            rsa_key_version=version,
            effective_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            device_id=customer_id,
            rsa_bits=2048,
        ),
        sdk_root=sdk_root,
    )


def build_mcap_vault(root: Path) -> Path:
    """The fixtures' key as vault version 2, another key as version 1."""
    import_key_dir(root, ROBOCAP_ID, 1, OTHER_KEY_DIR)
    import_key_dir(root, ROBOCAP_ID, 2, (VECTORS / MANIFEST["public_key"]).parent)
    return root


def fixture_user_private_pem() -> bytes:
    return (VECTORS / MANIFEST["user_private_key"]).read_bytes()
