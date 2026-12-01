"""
dh.py — ECDH key exchange using X25519.

Flow:
  1. Each peer generates an ephemeral X25519 key pair per session.
  2. Peers exchange public keys over the wire.
  3. Both derive the same 32-byte shared secret via DH.
  4. Shared secret is passed to HKDF to produce a 32-byte AES key.

Why X25519?
  - Faster and safer than classic DH (no small-subgroup attacks).
  - Keys are always valid — no parameter validation needed.
  - 128-bit security level.
"""

import os
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization


class DHSession:
    """Manages one ECDH session key exchange."""

    def __init__(self):
        # Generate ephemeral private key (new one every session = PFS)
        self._private_key: X25519PrivateKey = X25519PrivateKey.generate()
        self._shared_secret: bytes | None = None
        self._session_key: bytes | None = None

    # ------------------------------------------------------------------ #
    # Public key (send this to the peer)
    # ------------------------------------------------------------------ #

    def public_key_bytes(self) -> bytes:
        """Return raw 32-byte public key to send over the wire."""
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    # ------------------------------------------------------------------ #
    # Derive shared session key after receiving peer's public key
    # ------------------------------------------------------------------ #

    def derive_session_key(self, peer_public_bytes: bytes, info: bytes = b"p2p-messenger-v1") -> bytes:
        """
        Perform DH exchange and derive a 32-byte AES session key via HKDF.

        Args:
            peer_public_bytes: Raw 32-byte X25519 public key from the peer.
            info:              HKDF context string — binds the key to this app.

        Returns:
            32-byte session key (used for AES-256-GCM).
        """
        peer_pub = X25519PublicKey.from_public_bytes(peer_public_bytes)
        self._shared_secret = self._private_key.exchange(peer_pub)

        # HKDF stretches / domain-separates the raw DH output
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        )
        self._session_key = hkdf.derive(self._shared_secret)
        return self._session_key

    @property
    def session_key(self) -> bytes:
        if self._session_key is None:
            raise RuntimeError("Call derive_session_key() first.")
        return self._session_key
