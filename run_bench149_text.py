# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Text bench runner

How to run:
  1) Terminal A: python3 run_server146.py
  2) Terminal B: python3 run_bench146_text.py

This script:
- connects as QSPClientAsync
- performs handshake
- repeatedly sends a short TEXT payload
- measures throughput (RPS)
"""

from __future__ import annotations

import asyncio
import logging

from diagnostics.logging_config import setup_logging
from diagnostics.bench_runner import run_bench
from api.qsp_client_async import QSPClientAsync


setup_logging()
logging.getLogger().setLevel(logging.INFO)
LOGGER = logging.getLogger(__name__)


HOST = "127.0.0.1"
PORT = 9046

# ベンチ回数（ここを増減）
ROUNDS = 200
WARMUP = 10


async def main() -> None:
    c = QSPClientAsync(host=HOST, port=PORT)

    await c.connect()

    # 1回分の送信処理（ベンチがここを何回も呼ぶ）
    async def send_one() -> None:
        # あなたの実装に合わせて送信メソッド名を統一してください
        # 例: send_text / send_data_text / send_message など
        #
        # ここでは Stage146で通っていた「TEXT送信」を想定して
        # send_text() を呼びます。
        await c.send_text("Hello Stage146 (bench)")

    total, rps = await run_bench(send_one, rounds=ROUNDS, warmup=WARMUP)

    LOGGER.info("ST146.BENCH: rounds=%d total=%.6fs rps=%.2f", ROUNDS, total, rps)

    await c.close()


if __name__ == "__main__":
    asyncio.run(main())
