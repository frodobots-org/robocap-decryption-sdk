from __future__ import annotations

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class GcmAuthError(Exception):
    """The GCM tag does not hold for this key, nonce, ciphertext and AAD."""


def gcm_open(cek: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes:
    """AES-128-GCM decrypt and verify; ciphertext_and_tag ends with the 16-byte tag."""
    try:
        return AESGCM(cek).decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag:
        raise GcmAuthError("GCM authentication failed") from None

