"""
aes.py — AES-256-GCM authenticated encryption.

Why GCM mode?
  - Encryption + integrity check in one pass.
  - Any bit-flip in ciphertext → authentication tag fails → decryption rejected.
  - No separate HMAC needed.

Message wire format (all concatenated):
  [ nonce (12 bytes) | tag (16 bytes) | ciphertext (variable) ]
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class AESCipher:
    """AES-256-GCM encrypt / decrypt wrapper."""

    NONCE_SIZE = 12  # 96-bit nonce recommended for GCM
    TAG_SIZE   = 16  # 128-bit authentication tag

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError(f"Key must be 32 bytes, got {len(key)}")
        self._aes = AESGCM(key)

    # ------------------------------------------------------------------ #
    # Encrypt
    # ------------------------------------------------------------------ #

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """
        Encrypt plaintext and return: nonce + ciphertext_with_tag.

        Args:
            plaintext: Raw message bytes.
            aad:       Additional authenticated data (not encrypted, but verified).
                       Pass sender identity / timestamp here for extra binding.

        Returns:
            bytes: nonce (12) + ciphertext+tag (len(plaintext)+16)
        """
        nonce = os.urandom(self.NONCE_SIZE)
        # AESGCM.encrypt returns ciphertext + 16-byte tag appended
        ct_with_tag = self._aes.encrypt(nonce, plaintext, aad or None)
        return nonce + ct_with_tag

    # ------------------------------------------------------------------ #
    # Decrypt
    # ------------------------------------------------------------------ #

    def decrypt(self, payload: bytes, aad: bytes = b"") -> bytes:
        """
        Decrypt and verify payload produced by encrypt().

        Raises:
            cryptography.exceptions.InvalidTag: if ciphertext was tampered.
        """
        if len(payload) < self.NONCE_SIZE + self.TAG_SIZE:
            raise ValueError("Payload too short — corrupted?")

        nonce      = payload[:self.NONCE_SIZE]
        ct_with_tag = payload[self.NONCE_SIZE:]
        return self._aes.decrypt(nonce, ct_with_tag, aad or None)
