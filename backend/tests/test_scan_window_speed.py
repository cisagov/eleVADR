"""The scan detector's sliding window gives the same answer as the slow version it replaced, and stays fast."""

from __future__ import annotations

import random
import time
from collections import Counter

import pytest

from backend.integration.detector_runtime import ensure_detector_package

ensure_detector_package()
from elevadr_modules.modules import port_host_scanning as scanning  # noqa: E402


def best_window_reference(items, *, distinct_key, minimum_distinct):
    """The version that rebuilt and recounted the whole window for every row. Kept here as the thing to match."""
    ordered = sorted(items, key=lambda item: item["timestamp"])
    left = 0
    best = None
    counts: Counter = Counter()
    for right, item in enumerate(ordered):
        counts[distinct_key(item)] += 1
        while item["timestamp"] - ordered[left]["timestamp"] > scanning.WINDOW_SECONDS:
            old_key = distinct_key(ordered[left])
            counts[old_key] -= 1
            if counts[old_key] <= 0:
                del counts[old_key]
            left += 1
        if len(counts) >= minimum_distinct:
            candidate = ordered[left : right + 1]
            if best is None:
                best = candidate
            else:
                candidate_distinct = len({distinct_key(x) for x in candidate})
                best_distinct = len({distinct_key(x) for x in best})
                if candidate_distinct > best_distinct or (candidate_distinct == best_distinct and len(candidate) > len(best)):
                    best = candidate
    return best


def random_items(rng: random.Random, count: int, ports: int, spread: float):
    return [{"timestamp": rng.uniform(0, spread), "port": rng.randrange(ports), "n": index} for index, _ in enumerate(range(count))]


@pytest.mark.parametrize("seed", range(40))
def test_the_same_window_is_chosen_as_before(seed: int) -> None:
    rng = random.Random(seed)
    items = random_items(rng, rng.randrange(1, 400), ports=rng.choice([3, 20, 120, 600]), spread=rng.choice([1.0, 8.0, 40.0, 300.0]))
    minimum = rng.choice([1, 3, 10, 25])
    key = lambda item: item["port"]  # noqa: E731
    assert scanning._best_window(items, distinct_key=key, minimum_distinct=minimum) == best_window_reference(items, distinct_key=key, minimum_distinct=minimum)


def test_ties_keep_the_earlier_window_as_before() -> None:
    # two separate bursts with the same number of distinct ports and the same size: the first one wins
    first = [{"timestamp": 1.0 + i * 0.01, "port": i} for i in range(30)]
    second = [{"timestamp": 500.0 + i * 0.01, "port": i} for i in range(30)]
    window = scanning._best_window(first + second, distinct_key=lambda item: item["port"], minimum_distinct=20)
    assert window == best_window_reference(first + second, distinct_key=lambda item: item["port"], minimum_distinct=20)
    assert window[0]["timestamp"] < 100


def test_nothing_is_returned_when_no_window_has_enough_distinct_values() -> None:
    items = [{"timestamp": float(i), "port": 80} for i in range(50)]
    assert scanning._best_window(items, distinct_key=lambda item: item["port"], minimum_distinct=5) is None
    assert scanning._best_window([], distinct_key=lambda item: item["port"], minimum_distinct=1) is None


def test_a_large_scan_is_not_quadratic() -> None:
    """150,000 probes in one burst used to take minutes (every row recounted the whole window); now it is a moment."""
    rng = random.Random(1)
    items = [{"timestamp": index * 0.0001, "port": rng.randrange(1, 65536)} for index in range(150_000)]
    started = time.perf_counter()
    window = scanning._best_window(items, distinct_key=lambda item: item["port"], minimum_distinct=50)
    assert time.perf_counter() - started < 10, "the window is not being counted incrementally"
    assert window is not None and len(window) > 1000
