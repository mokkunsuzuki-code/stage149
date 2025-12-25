# MIT License © 2025 Motohiro Suzuki
"""
Stage146: Bench runner utility

- run_bench() executes an async callable repeatedly and reports:
  - total seconds
  - requests per second (RPS)

Design note:
- rounds is keyword-only to prevent accidental double passing
  (positional + keyword) which caused:
    TypeError: got multiple values for argument 'rounds'
"""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Tuple


async def run_bench(
    send_one: Callable[[], Awaitable[None]],
    *,
    rounds: int = 100,
    warmup: int = 5,
) -> Tuple[float, float]:
    """
    Run a simple benchmark.

    Args:
        send_one: async function that performs one operation.
        rounds: number of measured iterations (keyword-only).
        warmup: warmup iterations before measurement (keyword-only).

    Returns:
        (total_seconds, rps)
    """
    if not isinstance(rounds, int) or rounds <= 0:
        raise ValueError(f"rounds must be positive int, got {rounds!r}")
    if not isinstance(warmup, int) or warmup < 0:
        raise ValueError(f"warmup must be int >= 0, got {warmup!r}")

    # warmup
    for _ in range(warmup):
        await send_one()

    t0 = time.perf_counter()
    for _ in range(rounds):
        await send_one()
    t1 = time.perf_counter()

    total = t1 - t0
    rps = float(rounds) / total if total > 0 else 0.0
    return total, rps
