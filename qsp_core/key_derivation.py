# MIT License © 2025 Motohiro Suzuki
"""
Stage149: Hybrid Key Derivation (QKD + PQC-KEM) using HKDF

K_session = HKDF( salt, QKD_key || PQC_KEM_key, info, L )

- "salt" binds derivation to session/epoch context
- "info" binds usage/domain separation (session key vs other keys)

This module is algorithm-agnostic:
- QKD source is a KeySource
- KEM source is a KeySource
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Dict, Tuple

from qsp_core.hkdf import hkdf
from qsp_core.key_source import KeySource


def _b(x: str) -> bytes:
    return x.encode("utf-8")


@dataclass(frozen=True)
class HybridDerivationReport:
    session_key: bytes
    salt: bytes
    info: bytes
    qkd_meta: Dict[str, Any]
    kem_meta: Dict[str, Any]


class HybridKeyDeriver:
    def __init__(self, qkd: KeySource, kem: KeySource) -> None:
        self.qkd = qkd
        self.kem = kem

    def derive_session_key(
        self,
        out_len: int = 32,
        salt: bytes | None = None,
        info: bytes | None = None,
        qkd_len: int = 32,
        kem_len: int = 32,
    ) -> HybridDerivationReport:
        if salt is None:
            # Bind to process-level “session” context for demo.
            # Replace with real session_id/epoch in Stage150 integration.
            salt = os.urandom(16)

        if info is None:
            info = _b("QSP-Stage149-SessionKey-v1")

        qkd_key = self.qkd.next_key(int(qkd_len))
        kem_key = self.kem.next_key(int(kem_len))

        ikm = qkd_key + kem_key
        session_key = hkdf(salt=salt, ikm=ikm, info=info, length=int(out_len))

        return HybridDerivationReport(
            session_key=session_key,
            salt=bytes(salt),
            info=bytes(info),
            qkd_meta=self.qkd.last_meta(),
            kem_meta=self.kem.last_meta(),
        )
