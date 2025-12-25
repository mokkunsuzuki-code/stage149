# MIT License © 2025 Motohiro Suzuki
"""
Stage146: QSP Async Server – Key Lifecycle (epoch/rekey) minimal working

- Handshake is signed (client->server) and server replies with signed ACK.
- Session initial key K0 is derived from client_random || server_random.
- DATA frames are encrypted (AES-GCM preferred; fallback demo XOR).
- Rekey: REKEY / REKEY_ACK to advance epoch and derive new key.

This stage proves "key lifecycle plumbing":
- epoch changes
- deterministic key derivation
- synchronized rekey acknowledgements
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
from qsp_core.session_cipher import decrypt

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


class QSPServerAsync:
    def __init__(self, host: str = "127.0.0.1", port: int = 9046) -> None:
        self.host = host
        self.port = port

        self.policy = QSPPolicy()
        self.sig = SigEngine(self.policy.sig_alg)
        self.km: Optional[KeyManager] = None

        self._server: Optional[asyncio.base_events.Server] = None
        self._seq_in: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        socknames = []
        for s in self._server.sockets or []:
            try:
                socknames.append(str(s.getsockname()))
            except Exception:
                pass
        LOGGER.info("ST146.SERVER: Listening on %s", ", ".join(socknames) if socknames else f"{self.host}:{self.port}")

        async with self._server:
            await self._server.serve_forever()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = self._peer(writer)
        LOGGER.info("ST146.SERVER: Session opened: %s", peer)
        try:
            await self._handshake(reader, writer, peer)
            await self._loop(reader, writer, peer)
        except asyncio.IncompleteReadError:
            LOGGER.info("ST146.SERVER: Client disconnected early: %s", peer)
        except Exception as e:
            LOGGER.exception("ST146.SERVER: Handler error: %s (%s)", peer, e)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            LOGGER.info("ST146.SERVER: Session closed: %s", peer)

    async def _handshake(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: str) -> None:
        hdr, payload, sig = await read_frame(reader)
        if hdr.ftype != QSPFrameType.HANDSHAKE:
            raise ValueError(f"expected HANDSHAKE, got {hdr.ftype}")

        req = json.loads(payload.decode("utf-8"))
        chosen = str(req.get("chosen_sig_alg") or "").strip().lower()
        if chosen and chosen != self.policy.sig_alg.lower():
            raise ValueError(f"sig_alg mismatch: client={chosen} server={self.policy.sig_alg}")

        client_pub = self._extract_pub(req, "client_pub_b64", "client_pub_hex", "client_pub")
        if client_pub is None:
            raise ValueError("missing client public key")

        client_random = self._extract_bytes(req, "client_random_b64", "client_random_hex", "client_random")
        if client_random is None or len(client_random) < 16:
            raise ValueError("missing/invalid client_random")

        # verify client handshake signature
        if not self.sig.verify(sig=sig, msg=payload, peer_pk=client_pub):
            raise ValueError("handshake signature verify failed")

        server_random = os.urandom(32)
        ack_obj = {
            "ver": 146,
            "ok": True,
            "chosen_sig_alg": self.policy.sig_alg,
            "server_pub_b64": _b64e(self.sig.public_key()),
            "server_random_b64": _b64e(server_random),
            "cipher": self.policy.cipher,
            "rekey_interval": self.policy.rekey_interval,
        }
        ack_payload = json.dumps(ack_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ack_sig = self.sig.sign(ack_payload)

        ack_hdr = QSPFrameHeader(
            ftype=QSPFrameType.HANDSHAKE_ACK,
            flags=0,
            stream_id=0,
            seq=0,
            epoch=0,
            payload_len=len(ack_payload),
            sig_len=len(ack_sig),
        )
        writer.write(encode_frame(ack_hdr, ack_payload, ack_sig))
        await writer.drain()

        # derive initial session key K0 (both sides can compute)
        ikm = client_random + server_random
        k0 = hkdf_sha256(ikm=ikm, salt=None, info=b"QSP146 session K0", length=32)
        self.km = KeyManager.from_initial_key(k0, self.policy)
        self._seq_in = 0

        LOGGER.info("ST146.SERVER: HANDSHAKE OK (sig=%s cipher=%s rekey=%s) peer=%s",
                    self.policy.sig_alg, self.policy.cipher, self.policy.rekey_interval, peer)

    async def _loop(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer: str) -> None:
        if self.km is None:
            raise RuntimeError("km not initialized")

        while True:
            hdr, payload, sig = await read_frame(reader)

            if hdr.ftype == QSPFrameType.DATA:
                await self._handle_data(hdr, payload, peer)

            elif hdr.ftype == QSPFrameType.REKEY:
                await self._handle_rekey(hdr, payload, writer, peer)

            else:
                raise ValueError(f"unexpected frame type: {hdr.ftype}")

    async def _handle_data(self, hdr: QSPFrameHeader, payload: bytes, peer: str) -> None:
        assert self.km is not None

        # epoch must match current server epoch
        if hdr.epoch != self.km.epoch:
            raise ValueError(f"epoch mismatch: got={hdr.epoch} cur={self.km.epoch}")

        obj = json.loads(payload.decode("utf-8"))
        blob_b64 = str(obj.get("blob_b64") or "")
        if not blob_b64:
            raise ValueError("DATA missing blob_b64")

        blob = _b64d(blob_b64)
        pt = decrypt(self.policy.cipher, self.km.current_key(), blob, aad=b"QSP146-DATA")

        self._seq_in += 1
        self.km.note_data_received()

        text = pt.decode("utf-8", errors="replace")
        LOGGER.info("ST146.SERVER: DATA received (epoch=%s seq=%s) peer=%s text=%r", self.km.epoch, self._seq_in, peer, text)

    async def _handle_rekey(self, hdr: QSPFrameHeader, payload: bytes, writer: asyncio.StreamWriter, peer: str) -> None:
        assert self.km is not None

        obj = json.loads(payload.decode("utf-8"))
        next_epoch = int(obj.get("next_epoch"))
        if next_epoch != self.km.epoch + 1:
            raise ValueError(f"bad next_epoch: got={next_epoch} expected={self.km.epoch + 1}")

        # advance key
        self.km.advance_to_epoch(next_epoch)

        ack = {"ok": True, "epoch": self.km.epoch}
        ack_payload = json.dumps(ack, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ack_sig = b""  # control frames are already inside signed session boundary; keep empty for simplicity

        ack_hdr = QSPFrameHeader(
            ftype=QSPFrameType.REKEY_ACK,
            flags=0,
            stream_id=0,
            seq=0,
            epoch=self.km.epoch,
            payload_len=len(ack_payload),
            sig_len=0,
        )
        writer.write(encode_frame(ack_hdr, ack_payload, ack_sig))
        await writer.drain()

        LOGGER.info("ST146.SERVER: REKEY OK -> epoch=%s peer=%s", self.km.epoch, peer)

    def _extract_pub(self, req: dict, *keys: str) -> Optional[bytes]:
        for k in keys:
            v = req.get(k)
            if isinstance(v, str) and v.strip():
                s = v.strip()
                if k.endswith("_hex"):
                    try:
                        return bytes.fromhex(s)
                    except Exception:
                        return None
                # assume b64
                try:
                    return _b64d(s)
                except Exception:
                    pass
        return None

    def _extract_bytes(self, req: dict, *keys: str) -> Optional[bytes]:
        # accept b64/hex/generic
        for k in keys:
            v = req.get(k)
            if isinstance(v, str) and v.strip():
                s = v.strip()
                if k.endswith("_hex"):
                    try:
                        return bytes.fromhex(s)
                    except Exception:
                        return None
                try:
                    return _b64d(s)
                except Exception:
                    pass
                try:
                    return bytes.fromhex(s)
                except Exception:
                    pass
        return None

    def _peer(self, writer: asyncio.StreamWriter) -> str:
        try:
            info = writer.get_extra_info("peername")
            if isinstance(info, tuple) and len(info) >= 2:
                return f"({info[0]!r}, {info[1]!r})"
            return repr(info)
        except Exception:
            return "(unknown)"
