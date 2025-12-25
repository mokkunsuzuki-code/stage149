# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Message framing

Header format (network byte order):
  magic(4s) ver(u8) ftype(u8) flags(u16) stream_id(u16) seq(u32) epoch(u32) payload_len(u16) sig_len(u16)

This fixes past issues:
- pack expected N items mismatch
- "ftype" vs "type" keyword mismatch
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Tuple


MAGIC = b"QSP1"
VER = 146

_HDR_STRUCT = struct.Struct("!4sBBHHIIHH")
HDR_LEN = _HDR_STRUCT.size


class QSPFrameType(IntEnum):
    HANDSHAKE = 1
    HANDSHAKE_ACK = 2
    DATA = 3
    REKEY = 4
    REKEY_ACK = 5
    ERROR = 255


@dataclass(frozen=True)
class QSPFrameHeader:
    ftype: int
    flags: int
    stream_id: int
    seq: int
    epoch: int
    payload_len: int
    sig_len: int


def encode_frame(hdr: QSPFrameHeader, payload: bytes, sig: bytes) -> bytes:
    if len(payload) != int(hdr.payload_len):
        raise ValueError("payload_len mismatch")
    if len(sig) != int(hdr.sig_len):
        raise ValueError("sig_len mismatch")

    head = _HDR_STRUCT.pack(
        MAGIC,
        VER,
        int(hdr.ftype) & 0xFF,
        int(hdr.flags) & 0xFFFF,
        int(hdr.stream_id) & 0xFFFF,
        int(hdr.seq) & 0xFFFFFFFF,
        int(hdr.epoch) & 0xFFFFFFFF,
        int(hdr.payload_len) & 0xFFFF,
        int(hdr.sig_len) & 0xFFFF,
    )
    return head + payload + sig


def decode_header(buf: bytes) -> QSPFrameHeader:
    if len(buf) != HDR_LEN:
        raise ValueError("bad header size")
    magic, ver, ftype, flags, stream_id, seq, epoch, payload_len, sig_len = _HDR_STRUCT.unpack(buf)
    if magic != MAGIC:
        raise ValueError("bad magic")
    if ver != VER:
        raise ValueError(f"bad ver: {ver}")
    return QSPFrameHeader(
        ftype=int(ftype),
        flags=int(flags),
        stream_id=int(stream_id),
        seq=int(seq),
        epoch=int(epoch),
        payload_len=int(payload_len),
        sig_len=int(sig_len),
    )


async def read_exactly(reader: asyncio.StreamReader, n: int) -> bytes:
    b = await reader.readexactly(n)
    if len(b) != n:
        raise asyncio.IncompleteReadError(partial=b, expected=n)
    return b


async def read_frame(reader: asyncio.StreamReader) -> Tuple[QSPFrameHeader, bytes, bytes]:
    hb = await read_exactly(reader, HDR_LEN)
    hdr = decode_header(hb)
    payload = await read_exactly(reader, hdr.payload_len)
    sig = await read_exactly(reader, hdr.sig_len)
    return hdr, payload, sig
