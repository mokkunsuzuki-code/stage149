# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from typing import List


def client_supported_sig_algs() -> List[str]:
    # 署名の可換性（Stage145/146）
    # まずSPHINCS+、次にDilithium、最後にHMAC_DEMO（デバッグ）
    return ["SPHINCS_PQCLEAN", "DILITHIUM_PQCLEAN", "HMAC_DEMO"]


def server_choose_sig_alg(client_algs: List[str]) -> str:
    forced = os.getenv("QSP_FORCE_SIG_ALG", "").strip()
    if forced:
        if forced in client_algs:
            return forced
        return ""

    prefer = ["SPHINCS_PQCLEAN", "DILITHIUM_PQCLEAN", "HMAC_DEMO"]
    for p in prefer:
        if p in client_algs:
            return p
    return ""
