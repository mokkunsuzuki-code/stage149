# MIT License © 2025 Motohiro Suzuki
import asyncio
import logging

from diagnostics.logging_config import setup_logging
from api.qsp_client_async import QSPClientAsync

setup_logging()
logging.getLogger().setLevel(logging.INFO)


async def main() -> None:
    c = QSPClientAsync(host="127.0.0.1", port=9046)
    await c.connect()

    # demo: send a few messages to trigger rekey
    await c.send_text("Hello Stage146 (1)")
    await c.send_text("Hello Stage146 (2)")
    await c.send_text("Hello Stage146 (3) -> should trigger REKEY")
    await c.send_text("Hello Stage146 (4) after rekey")

    await c.close()


if __name__ == "__main__":
    asyncio.run(main())
