from __future__ import annotations

import os
import statistics
import time
from typing import Iterable

from .crypto import symmetric
from .crypto.symmetric import ALGORITHMS


def gather_symmetric_metrics(
    algorithm: str,
    message_sizes: Iterable[int] | None = None,
    iterations: int = 30,
) -> dict[str, object]:
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    message_sizes = list(message_sizes or (64, 256, 1024, 4096))
    key = symmetric.generate_key(algorithm)
    cipher_cls = ALGORITHMS[algorithm]["class"]

    measurements = []
    for size in message_sizes:
        data = os.urandom(size)
        cipher = cipher_cls(key)
        samples = []
        for _ in range(iterations):
            nonce = symmetric.generate_nonce(algorithm)
            start = time.perf_counter()
            cipher.encrypt(nonce, data, None)
            samples.append(time.perf_counter() - start)
        avg = statistics.fmean(samples)
        measurements.append(
            {
                "messageSize": size,
                "avgMicros": round(avg * 1_000_000, 2),
                "throughputMBs": round((size / avg) / 1_000_000, 2),
            }
        )

    return {
        "algorithm": algorithm,
        "iterations": iterations,
        "measurements": measurements,
    }





