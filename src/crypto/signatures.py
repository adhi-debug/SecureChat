"""
signatures.py — Ed25519 digital signatures.

Purpose:
  - Authenticate the DH public key exchange (prevents MITM).
  - Sign every message so the recipient can prove who sent it.

Why Ed25519?
  - Faster than RSA, safer than ECDSA (no random nonce reuse vulnerability).
  - Fixed 64-byte signatures, 32-byte keys.
  - Deterministic — same message always produces same signature.
"""

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


class SigningKey:
    """Ed25519 key pair for signing and verification."""

    def __init__(self):
        self._private_key: Ed25519PrivateKey = Ed25519PrivateKey.generate()

    # ------------------------------------------------------------------ #
    # Export keys (bytes, for sending over network or saving to disk)
    # ------------------------------------------------------------------ #

    def public_key_bytes(self) -> bytes:
        """Raw 32-byte public key."""
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def private_key_bytes(self) -> bytes:
        """Raw 32-byte private key (never send this!)."""
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    # ------------------------------------------------------------------ #
    # Sign
    # ------------------------------------------------------------------ #

    def sign(self, data: bytes) -> bytes:
        """Return 64-byte Ed25519 signature over data."""
        return self._private_key.sign(data)

    # ------------------------------------------------------------------ #
    # Verify (class method — only needs the public key)
    # ------------------------------------------------------------------ #

    @staticmethod
    def verify(public_key_bytes: bytes, data: bytes, signature: bytes) -> bool:
        """
        Verify signature against data using peer's public key.

        Returns:
            True  — signature valid.
            False — signature invalid or data tampered.
        """
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pub.verify(signature, data)
            return True
        except InvalidSignature:
            return False
