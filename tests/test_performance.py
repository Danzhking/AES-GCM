from __future__ import annotations

from app.performance import gather_symmetric_metrics


def test_performance_returns_measurements() -> None:
    result = gather_symmetric_metrics(
        "AES-GCM", message_sizes=(32, 64), iterations=5
    )
    assert result["measurements"]
    assert all(entry["avgMicros"] > 0 for entry in result["measurements"])






