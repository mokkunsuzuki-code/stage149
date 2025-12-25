# MIT License © 2025 Motohiro Suzuki
"""
Stage149: KeySource abstraction + factory

KeySource must provide:
- next_key(nbytes) -> bytes
- last_meta() -> dict (optional metadata)

This file wires:
- E91 (QKD) KeySource
- PQC-KEM KeySource (stub, replaceable later)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Protocol

from qsp_core.keysource_e91 import E91KeySource
from qsp_core.keysource_pqc_kem import PQCKEMStubKeySource


class KeySource(Protocol):
    def next_key(self, nbytes: int) -> bytes: ...
    def last_meta(self) -> Dict[str, Any]: ...


@dataclass
class _BaseMeta:
    _meta: Dict[str, Any] = field(default_factory=dict)

    def _set(self, k: str, v: Any) -> None:
        self._meta[str(k)] = v

    def last_meta(self) -> Dict[str, Any]:
        return dict(self._meta)


def create_key_source(name: str) -> KeySource:
    """
    Factory:
      - "e91" : QKD (E91) simulated via Qiskit Aer
      - "pqc-kem" : PQC-KEM stub (replace with ML-KEM/others later)
    """
    name = (name or "").strip().lower()
    if name in ("e91", "qkd", "qkd-e91"):
        shots_key = int(os.getenv("QSP_E91_SHOTS_KEY", "2048"))
        shots_chsh = int(os.getenv("QSP_E91_SHOTS_CHSH", "2048"))
        seed = os.getenv("QSP_E91_SEED", "").strip()
        seed_i = int(seed) if seed else None
        return E91KeySource(shots_key=shots_key, shots_chsh=shots_chsh, seed=seed_i)

    if name in ("pqc-kem", "kem", "pqc"):
        # In Stage149 we keep this as a replaceable module.
        # Replace this with ML-KEM/BIKE/HQC/X25519-hybrid etc later if desired.
        return PQCKEMStubKeySource()

    raise ValueError(f"unknown KeySource name: {name!r}")
