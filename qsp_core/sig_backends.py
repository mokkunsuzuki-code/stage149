# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Signature backends (ctypes + demo fallback)

This module provides:
- PQCleanCTypesBackend: load PQC signature wrappers via ctypes, with robust symbol resolution
- HmacDemoBackend: symmetric HMAC-SHA256 "demo" backend for tests / fallback (not PQC)

Why this exists:
- Prevent crashes when dylib symbol naming differs (try multiple known names)
- Support BOTH:
    A) our wrapper symbols: qsp_* / qsp_sphincs_* / qsp_dilithium_* ...
    B) raw PQClean symbols: PQCLEAN_*_crypto_sign_* ...
"""

from __future__ import annotations

import os
import ctypes
import hmac
import hashlib
import secrets
from dataclasses import dataclass
from typing import Callable


class SigBackendError(RuntimeError):
    pass


def _load_dylib(path: str) -> ctypes.CDLL:
    if not os.path.exists(path):
        raise SigBackendError(f"dylib not found: {path}")
    try:
        return ctypes.CDLL(path)
    except OSError as e:
        raise SigBackendError(f"failed to load dylib: {path} ({e})") from e


def _first_symbol(lib: ctypes.CDLL, names: list[str]) -> Callable:
    """
    Return the first existing symbol in `names`.
    Raise SigBackendError if none found.
    """
    for n in names:
        try:
            return getattr(lib, n)
        except AttributeError:
            continue
    raise SigBackendError(f"required symbol not found in dylib: tried {names}")


def _sym_candidates(prefixes: list[str], base: str, extra: list[str]) -> list[str]:
    """
    Build symbol candidates:
      - <prefix><base> for each prefix
      - plus extras
    """
    out: list[str] = []
    for p in prefixes:
        out.append(f"{p}{base}")
    out.extend(extra)
    # de-dup while keeping order
    seen = set()
    uniq: list[str] = []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq


@dataclass
class SignatureKeyPair:
    public_key: bytes
    secret_key: bytes


class SignatureBackend:
    name: str = "unknown"

    def publickeybytes(self) -> int:
        raise NotImplementedError

    def secretkeybytes(self) -> int:
        raise NotImplementedError

    def signaturebytes(self) -> int:
        raise NotImplementedError

    def keypair(self) -> SignatureKeyPair:
        raise NotImplementedError

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        raise NotImplementedError

    def verify(self, sig: bytes, msg: bytes, pk: bytes) -> bool:
        raise NotImplementedError


class HmacDemoBackend(SignatureBackend):
    """
    Demo backend (NOT PQC): HMAC-SHA256.

    Notes:
    - This is symmetric: public_key == secret_key (32 bytes)
    - Intended for dev/test fallback only.
    """

    name = "hmac-demo"

    _KLEN = 32
    _SLEN = 32

    def publickeybytes(self) -> int:
        return self._KLEN

    def secretkeybytes(self) -> int:
        return self._KLEN

    def signaturebytes(self) -> int:
        return self._SLEN

    def keypair(self) -> SignatureKeyPair:
        k = secrets.token_bytes(self._KLEN)
        return SignatureKeyPair(public_key=k, secret_key=k)

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        key = sk[: self._KLEN]
        return hmac.new(key, msg, hashlib.sha256).digest()

    def verify(self, sig: bytes, msg: bytes, pk: bytes) -> bool:
        key = pk[: self._KLEN]
        expected = hmac.new(key, msg, hashlib.sha256).digest()
        return hmac.compare_digest(sig, expected)


class PQCleanCTypesBackend(SignatureBackend):
    """
    Generic ctypes backend for PQC signature dylibs.

    Supports BOTH naming styles:

    (1) wrapper-style:
      - qsp_publickeybytes / qsp_keypair / qsp_sign / qsp_verify
      - qsp_sphincs_publickeybytes ... etc

    (2) raw PQClean-style:
      - PQCLEAN_<ALG>_crypto_sign_publickeybytes
      - PQCLEAN_<ALG>_crypto_sign_secretkeybytes
      - PQCLEAN_<ALG>_crypto_sign_signaturebytes  (or crypto_sign_bytes on some builds)
      - PQCLEAN_<ALG>_crypto_sign_keypair
      - PQCLEAN_<ALG>_crypto_sign_signature
      - PQCLEAN_<ALG>_crypto_sign_verify
    """

    def __init__(self, name: str, dylib_path: str, prefix_candidates: list[str]) -> None:
        self.name = name
        self.dylib_path = dylib_path
        self._lib = _load_dylib(dylib_path)

        # ---- resolve functions (try multiple symbol names) ----
        # bytes
        self._publickeybytes = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "publickeybytes",
                extra=["qsp_publickeybytes", "publickeybytes", "crypto_sign_publickeybytes"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_publickeybytes", extra=[]),
        )

        self._secretkeybytes = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "secretkeybytes",
                extra=["qsp_secretkeybytes", "secretkeybytes", "crypto_sign_secretkeybytes"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_secretkeybytes", extra=[]),
        )

        # detached signature bytes:
        # prefer crypto_sign_signaturebytes, but some builds expose crypto_sign_bytes
        self._signaturebytes = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "signaturebytes",
                extra=["qsp_signaturebytes", "signaturebytes", "crypto_sign_signaturebytes", "crypto_sign_bytes"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_signaturebytes", extra=[])
            + _sym_candidates(prefix_candidates, "crypto_sign_bytes", extra=[]),
        )

        # keypair/sign/verify
        self._keypair = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "keypair",
                extra=["qsp_keypair", "keypair", "crypto_sign_keypair", "crypto_sign_seed_keypair"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_keypair", extra=[])
            + _sym_candidates(prefix_candidates, "crypto_sign_seed_keypair", extra=[]),
        )

        # sign (detached signature)
        self._sign = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "sign",
                extra=["qsp_sign", "sign", "crypto_sign_signature"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_signature", extra=[]),
        )

        # verify (detached signature)
        self._verify = _first_symbol(
            self._lib,
            _sym_candidates(
                prefix_candidates,
                "verify",
                extra=["qsp_verify", "verify", "crypto_sign_verify"],
            )
            + _sym_candidates(prefix_candidates, "crypto_sign_verify", extra=[]),
        )

        # ---- set ctypes signatures ----
        self._publickeybytes.restype = ctypes.c_size_t
        self._secretkeybytes.restype = ctypes.c_size_t
        self._signaturebytes.restype = ctypes.c_size_t

        # keypair(pk*, sk*) -> int
        self._keypair.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        self._keypair.restype = ctypes.c_int

        # sign(sig*, siglen*, msg*, msglen, sk*) -> int
        self._sign.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        self._sign.restype = ctypes.c_int

        # verify(sig*, siglen, msg*, msglen, pk*) -> int
        self._verify.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
        ]
        self._verify.restype = ctypes.c_int

    def publickeybytes(self) -> int:
        return int(self._publickeybytes())

    def secretkeybytes(self) -> int:
        return int(self._secretkeybytes())

    def signaturebytes(self) -> int:
        return int(self._signaturebytes())

    def keypair(self) -> SignatureKeyPair:
        pk_len = self.publickeybytes()
        sk_len = self.secretkeybytes()
        pk = (ctypes.c_ubyte * pk_len)()
        sk = (ctypes.c_ubyte * sk_len)()

        rc = int(self._keypair(ctypes.byref(pk), ctypes.byref(sk)))
        if rc != 0:
            raise SigBackendError(f"{self.name}: keypair() failed rc={rc}")

        return SignatureKeyPair(bytes(pk), bytes(sk))

    def sign(self, msg: bytes, sk: bytes) -> bytes:
        sig_max = self.signaturebytes()
        sig = (ctypes.c_ubyte * sig_max)()
        siglen = ctypes.c_size_t(0)

        msg_buf = (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg)
        sk_buf = (ctypes.c_ubyte * len(sk)).from_buffer_copy(sk)

        rc = int(
            self._sign(
                ctypes.byref(sig),
                ctypes.byref(siglen),
                ctypes.byref(msg_buf),
                ctypes.c_size_t(len(msg)),
                ctypes.byref(sk_buf),
            )
        )
        if rc != 0:
            raise SigBackendError(f"{self.name}: sign() failed rc={rc}")

        return bytes(sig[: int(siglen.value)])

    def verify(self, sig: bytes, msg: bytes, pk: bytes) -> bool:
        sig_buf = (ctypes.c_ubyte * len(sig)).from_buffer_copy(sig)
        msg_buf = (ctypes.c_ubyte * len(msg)).from_buffer_copy(msg)
        pk_buf = (ctypes.c_ubyte * len(pk)).from_buffer_copy(pk)

        rc = int(
            self._verify(
                ctypes.byref(sig_buf),
                ctypes.c_size_t(len(sig)),
                ctypes.byref(msg_buf),
                ctypes.c_size_t(len(msg)),
                ctypes.byref(pk_buf),
            )
        )
        return rc == 0


def _repo_root_vendor_path(filename: str) -> str:
    # stage146/vendor/<filename>
    here = os.path.dirname(__file__)   # .../stage146/qsp_core
    root = os.path.dirname(here)       # .../stage146
    return os.path.join(root, "vendor", filename)


def get_sig_backend(sig_alg: str) -> SignatureBackend:
    """
    sig_alg examples:
      - "sphincs"
      - "dilithium"
      - "mldsa65"
      - "hmac" / "demo" (fallback)
    """
    sig_alg = (sig_alg or "").lower().strip()

    # demo/fallback
    if sig_alg in ("hmac", "demo", "hmac-demo"):
        return HmacDemoBackend()

    # optional override (debug / CI)
    override = os.environ.get("QSP_SIG_DYLIB", "").strip()
    if override:
        return PQCleanCTypesBackend(
            name=f"override:{sig_alg}",
            dylib_path=override,
            prefix_candidates=[
                "qsp_",
                "qsp_sphincs_",
                "qsp_dilithium_",
                "qsp_mldsa_",
                # raw PQClean prefixes are huge; you can add exact one via env if needed
            ],
        )

    if sig_alg == "sphincs":
        path = _repo_root_vendor_path("libqsp_sphincs_wrapper.dylib")
        return PQCleanCTypesBackend(
            name="sphincs",
            dylib_path=path,
            prefix_candidates=[
                "qsp_sphincs_",
                "qsp_",
                # raw PQClean example (from your nm output):
                "PQCLEAN_SPHINCSSHAKE256SSIMPLE_CLEAN_",
            ],
        )

    if sig_alg == "dilithium":
        path = _repo_root_vendor_path("libqsp_dilithium_wrapper.dylib")
        return PQCleanCTypesBackend(
            name="dilithium",
            dylib_path=path,
            prefix_candidates=[
                "qsp_dilithium_",
                "qsp_",
                # if your dilithium dylib is raw PQClean, add the exact prefix here later
            ],
        )

    if sig_alg in ("mldsa65", "ml-dsa-65", "ml_dsa_65"):
        path = _repo_root_vendor_path("libml_dsa_65_clean.dylib")
        return PQCleanCTypesBackend(
            name="mldsa65",
            dylib_path=path,
            prefix_candidates=[
                "qsp_mldsa_",
                "qsp_mldsa65_",
                "qsp_",
            ],
        )

    raise SigBackendError(f"unknown sig_alg: {sig_alg}")
