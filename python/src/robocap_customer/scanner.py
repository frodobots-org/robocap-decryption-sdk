from __future__ import annotations

from pathlib import Path

from robocap_decryption_sdk.io.mcap_enc import has_mcap_encryption
from robocap_decryption_sdk.io.mp4_cenc import has_cenc_tags


def scan_cenc_mp4(input_root: Path) -> list[Path]:
    """Recursively find CENC-tagged MP4 files under input_root."""
    root = input_root.expanduser().resolve()
    if not root.is_dir():
        return []

    found: list[Path] = []
    for path in root.rglob("*.mp4"):
        if not path.is_file():
            continue
        if path.name.endswith(".enc"):
            continue
        resolved = path.resolve()
        if has_cenc_tags(resolved):
            found.append(resolved)

    return sorted(found)


def scan_encrypted_mcap(input_root: Path) -> list[Path]:
    """Recursively find encrypted MCAP recordings (with robocap.encryption) under input_root."""
    root = input_root.expanduser().resolve()
    if not root.is_dir():
        return []

    found: list[Path] = []
    for path in root.rglob("*.mcap"):
        if not path.is_file():
            continue
        resolved = path.resolve()
        if has_mcap_encryption(resolved):
            found.append(resolved)

    return sorted(found)


def scan_unrepaired_mcap(input_root: Path) -> list[Path]:
    """Recordings the device has not repaired yet (*.mcap.part); they cannot be decrypted."""
    root = input_root.expanduser().resolve()
    if not root.is_dir():
        return []
    return sorted(p.resolve() for p in root.rglob("*.mcap.part") if p.is_file())
