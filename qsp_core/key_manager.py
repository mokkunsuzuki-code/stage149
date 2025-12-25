# MIT License © 2025 Motohiro Suzuki
"""
Stage146: KeyManager (epoch / rekey)

- Holds current epoch and key
- Rekey derives next key via HKDF(key, info="QSP146 epoch:<n>")
"""

from __future__ import annotations

from dataclasses import dataclass

from qsp_core.kdf import hkdf_sha256
from qsp_core.policy import QSPPolicy


@dataclass
class KeyManager:
    policy: QSPPolicy
    epoch: int
    key: bytes
    data_count_in_epoch: int = 0

    @classmethod
    def from_initial_key(cls, initial_key: bytes, policy: QSPPolicy) -> "KeyManager":
        if not isinstance(initial_key, (bytes, bytearray)) or len(initial_key) < 16:
            raise ValueError("initial_key must be bytes (>=16)")
        return cls(policy=policy, epoch=0, key=bytes(initial_key), data_count_in_epoch=0)

    def current_key(self) -> bytes:
        return self.key

    def should_rekey_after_send(self) -> bool:
        # called after incrementing data_count_in_epoch
        n = int(self.policy.rekey_interval)
        if n <= 0:
            return False
        return (self.data_count_in_epoch % n) == 0

    def note_data_sent(self) -> None:
        self.data_count_in_epoch += 1

    def note_data_received(self) -> None:
        # symmetrical counter (optional)
        pass

    def derive_key_for_epoch(self, target_epoch: int) -> bytes:
        if target_epoch < 0:
            raise ValueError("epoch must be >= 0")
        if target_epoch == self.epoch:
            return self.key
        if target_epoch < self.epoch:
            raise ValueError("cannot go back to past epoch")

        k = self.key
        e = self.epoch
        while e < target_epoch:
            e += 1
            info = f"QSP146 epoch:{e}".encode("utf-8")
            k = hkdf_sha256(ikm=k, salt=None, info=info, length=32)
        return k

    def advance_to_epoch(self, next_epoch: int) -> None:
        if next_epoch <= self.epoch:
            raise ValueError(f"next_epoch must be > current epoch (cur={self.epoch}, next={next_epoch})")
        self.key = self.derive_key_for_epoch(next_epoch)
        self.epoch = next_epoch
        self.data_count_in_epoch = 0
