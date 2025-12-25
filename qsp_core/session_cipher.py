# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Session cipher

Preferred: AES-GCM (cryptography)
Fallback: demo XOR stream (NOT secure) for environments without cryptography

Wire format for encrypt():
  nonce(12) || ciphertext(+tag for AESGCM)
"""

from __future__ import annotations

import os
import hashlib


class CipherError(RuntimeError):
    pass


def _aesgcm_available() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
        return True
    except Exception:
        return False


def encrypt(policy_cipher: str, key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    c = (policy_cipher or "").lower().strip()
    if c in ("aesgcm", "aes-gcm") and _aesgcm_available():
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if len(key) not in (16, 24, 32):
            # derive a 32-byte key deterministically
            key = hashlib.sha256(key).digest()

        nonce = os.urandom(12)
        aes = AESGCM(key)
        ct = aes.encrypt(nonce, plaintext, aad)
        return nonce + ct

    # fallback demo (NOT secure)
    return _demo_xor_encrypt(key, plaintext)


def decrypt(policy_cipher: str, key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    c = (policy_cipher or "").lower().strip()
    if c in ("aesgcm", "aes-gcm") and _aesgcm_available():
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        if len(blob) < 13:
            raise CipherError("ciphertext too short")

        if len(key) not in (16, 24, 32):
            key = hashlib.sha256(key).digest()

        nonce = blob[:12]
        ct = blob[12:]
        aes = AESGCM(key)
        return aes.decrypt(nonce, ct, aad)

    return _demo_xor_decrypt(key, blob)


def _demo_keystream(key: bytes, n: int) -> bytes:
    # simple deterministic stream from SHA256 chaining (demo only)
    out = b""
    seed = hashlib.sha256(key).digest()
    while len(out) < n:
        seed = hashlib.sha256(seed).digest()
        out += seed
    return out[:n]


def _demo_xor_encrypt(key: bytes, plaintext: bytes) -> bytes:
    ks = _demo_keystream(key, len(plaintext))
    return bytes([a ^ b for a, b in zip(plaintext, ks)])


def _demo_xor_decrypt(key: bytes, blob: bytes) -> bytes:
    # xor is symmetric
    return _demo_xor_encrypt(key, blob)
