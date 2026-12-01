"""Tests for crypto layer."""

import pytest
from src.crypto.dh         import DHSession
from src.crypto.aes        import AESCipher
from src.crypto.signatures import SigningKey


# ------------------------------------------------------------------ #
# DH key exchange
# ------------------------------------------------------------------ #

class TestDHSession:
    def test_both_sides_derive_same_key(self):
        alice = DHSession()
        bob   = DHSession()

        key_a = alice.derive_session_key(bob.public_key_bytes())
        key_b = bob.derive_session_key(alice.public_key_bytes())

        assert key_a == key_b, "Shared keys must match"
        assert len(key_a) == 32, "Key must be 32 bytes (AES-256)"

    def test_different_sessions_different_keys(self):
        """Ephemeral keys — every session produces a different key (PFS)."""
        a1 = DHSession(); b1 = DHSession()
        a2 = DHSession(); b2 = DHSession()

        key1 = a1.derive_session_key(b1.public_key_bytes())
        key2 = a2.derive_session_key(b2.public_key_bytes())

        assert key1 != key2

    def test_session_key_raises_before_derivation(self):
        dh = DHSession()
        with pytest.raises(RuntimeError):
            _ = dh.session_key


# ------------------------------------------------------------------ #
# AES-256-GCM
# ------------------------------------------------------------------ #

class TestAESCipher:
    def setup_method(self):
        import os
        self.key    = os.urandom(32)
        self.cipher = AESCipher(self.key)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"Hello, secure world!"
        ct        = self.cipher.encrypt(plaintext)
        recovered = self.cipher.decrypt(ct)
        assert recovered == plaintext

    def test_with_aad(self):
        pt  = b"message with AAD"
        ct  = self.cipher.encrypt(pt, aad=b"alice")
        out = self.cipher.decrypt(ct, aad=b"alice")
        assert out == pt

    def test_wrong_aad_rejected(self):
        from cryptography.exceptions import InvalidTag
        pt = b"secret"
        ct = self.cipher.encrypt(pt, aad=b"alice")
        with pytest.raises(InvalidTag):
            self.cipher.decrypt(ct, aad=b"mallory")

    def test_tampered_ciphertext_rejected(self):
        from cryptography.exceptions import InvalidTag
        pt = b"tamper me"
        ct = bytearray(self.cipher.encrypt(pt))
        ct[-1] ^= 0xFF   # flip a bit
        with pytest.raises(InvalidTag):
            self.cipher.decrypt(bytes(ct))

    def test_different_nonce_each_call(self):
        """Same plaintext must produce different ciphertext every time."""
        pt  = b"repeat"
        ct1 = self.cipher.encrypt(pt)
        ct2 = self.cipher.encrypt(pt)
        assert ct1 != ct2

    def test_wrong_key_size_raises(self):
        with pytest.raises(ValueError):
            AESCipher(b"tooshort")


# ------------------------------------------------------------------ #
# Ed25519 signatures
# ------------------------------------------------------------------ #

class TestSigningKey:
    def setup_method(self):
        self.key = SigningKey()

    def test_sign_verify(self):
        data = b"authenticate this"
        sig  = self.key.sign(data)
        assert SigningKey.verify(self.key.public_key_bytes(), data, sig)

    def test_wrong_data_fails(self):
        sig = self.key.sign(b"original")
        assert not SigningKey.verify(self.key.public_key_bytes(), b"tampered", sig)

    def test_wrong_key_fails(self):
        other = SigningKey()
        sig   = self.key.sign(b"data")
        assert not SigningKey.verify(other.public_key_bytes(), b"data", sig)

    def test_public_key_is_32_bytes(self):
        assert len(self.key.public_key_bytes()) == 32

    def test_signature_is_64_bytes(self):
        assert len(self.key.sign(b"x")) == 64
