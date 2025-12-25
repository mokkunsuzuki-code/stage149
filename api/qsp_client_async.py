# MIT License © 2025 Motohiro Suzuki
"""
Stage146: QSP Async Client – Key Lifecycle (epoch/rekey) minimal working

- Signed HANDSHAKE, verify server ACK signature
- Derive K0 from client_random||server_random
- Encrypt DATA with session key (AES-GCM preferred)
- Rekey every policy.rekey_interval DATA frames (REKEY/ACK)
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
from typing import Optional

from qsp_core.policy import QSPPolicy
from qsp_core.sig_engine import SigEngine
from qsp_core.key_manager import KeyManager
from qsp_core.kdf import hkdf_sha256
from qsp_core.session_cipher import encrypt

from transport.message_frame import (
    QSPFrameType,
    QSPFrameHeader,
    encode_frame,
    read_frame,
)

LOGGER = logging.getLogger(__name__)


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


class QSPClientAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9046) -> None:
        self.host = host
        self.port = port

        self.policy = QSPPolicy()
        self.sig = SigEngine(self.policy.sig_alg)

        self.km: Optional[KeyManager] = None

        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        self._seq_out: int = 0

    async def connect(self) -> None:
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        LOGGER.info("ST146.CLIENT: Connected to %s:%s", self.host, self.port)
        await self._handshake()

    async def close(self) -> None:
        if self.writer is not None:
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
        LOGGER.info("ST146.CLIENT: Closed")

    async def send_text(self, text: str) -> None:
        if self.km is None:
            raise RuntimeError("not connected")
        await self._send_data(text.encode("utf-8"))

        # after sending, check if we should rekey
        self.km.note_data_sent()
        if self.km.should_rekey_after_send():
            await self._send_rekey()

    async def _handshake(self) -> None:
        if self.reader is None or self.writer is None:
            raise RuntimeError("no transport")

        client_random = os.urandom(32)
        req_obj = {
            "ver": 146,
            "chosen_sig_alg": self.policy.sig_alg,
            "client_pub_b64": _b64e(self.sig.public_key()),
            "client_random_b64": _b64e(client_random),
        }
        payload = json.dumps(req_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        sig = self.sig.sign(payload)

        hdr = QSPFrameHeader(
            ftype=QSPFrameType.HANDSHAKE,
            flags=0,
            stream_id=0,
            seq=0,
            epoch=0,
            payload_len=len(payload),
            sig_len=len(sig),
        )
        self.writer.write(encode_frame(hdr, payload, sig))
        await self.writer.drain()
        LOGGER.info("ST146.CLIENT: HANDSHAKE sent (alg=%s)", self.policy.sig_alg)

        # recv ACK
        ah, ap, asig = await read_frame(self.reader)
        if ah.ftype != QSPFrameType.HANDSHAKE_ACK:
            raise ValueError(f"expected HANDSHAKE_ACK, got {ah.ftype}")

        ack = json.loads(ap.decode("utf-8"))
        if not bool(ack.get("ok")):
            raise ValueError("handshake ack not ok")

        server_pub_b64 = str(ack.get("server_pub_b64") or "")
        server_random_b64 = str(ack.get("server_random_b64") or "")
        if not server_pub_b64 or not server_random_b64:
            raise ValueError("handshake ack missing server_pub/server_random")

        server_pub = _b64d(server_pub_b64)
        server_random = _b64d(server_random_b64)

        # verify server signature over ack payload
        if not self.sig.verify(sig=asig, msg=ap, peer_pk=server_pub):
            raise ValueError("server handshake ACK signature verify failed")

        # adopt server policy hints (optional)
        cipher = str(ack.get("cipher") or self.policy.cipher)
        rekey_interval = int(ack.get("rekey_interval") or self.policy.rekey_interval)
        self.policy = QSPPolicy(sig_alg=self.policy.sig_alg, cipher=cipher, rekey_interval=rekey_interval)

        # derive K0
        ikm = client_random + server_random
        k0 = hkdf_sha256(ikm=ikm, salt=None, info=b"QSP146 session K0", length=32)
        self.km = KeyManager.from_initial_key(k0, self.policy)
        self._seq_out = 0

        LOGGER.info("ST146.CLIENT: HANDSHAKE_ACK ok=True cipher=%s rekey=%s", self.policy.cipher, self.policy.rekey_interval)

    async def _send_data(self, plaintext: bytes) -> None:
        if self.writer is None or self.km is None:
            raise RuntimeError("not connected")

        blob = encrypt(self.policy.cipher, self.km.current_key(), plaintext, aad=b"QSP146-DATA")
        obj = {"blob_b64": _b64e(blob)}
        payload = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        self._seq_out += 1
        hdr = QSPFrameHeader(
            ftype=QSPFrameType.DATA,
            flags=0,
            stream_id=0,
            seq=self._seq_out,
            epoch=self.km.epoch,
            payload_len=len(payload),
            sig_len=0,
        )
        self.writer.write(encode_frame(hdr, payload, b""))
        await self.writer.drain()
        LOGGER.info("ST146.CLIENT: DATA sent (epoch=%s seq=%s len=%s)", self.km.epoch, self._seq_out, len(plaintext))

    async def _send_rekey(self) -> None:
        if self.writer is None or self.reader is None or self.km is None:
            raise RuntimeError("not connected")

        next_epoch = self.km.epoch + 1
        payload = json.dumps({"next_epoch": next_epoch}, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        hdr = QSPFrameHeader(
            ftype=QSPFrameType.REKEY,
            flags=0,
            stream_id=0,
            seq=0,
            epoch=self.km.epoch,
            payload_len=len(payload),
            sig_len=0,
        )
        self.writer.write(encode_frame(hdr, payload, b""))
        await self.writer.drain()

        # wait ACK
        ah, ap, _ = await read_frame(self.reader)
        if ah.ftype != QSPFrameType.REKEY_ACK:
            raise ValueError(f"expected REKEY_ACK, got {ah.ftype}")
        ack = json.loads(ap.decode("utf-8"))
        if not bool(ack.get("ok")):
            raise ValueError("rekey ack not ok")

        # advance local key to next epoch
        self.km.advance_to_epoch(next_epoch)
        LOGGER.info("ST146.CLIENT: REKEY OK -> epoch=%s", self.km.epoch)
