"""Per-user caps on saved items, so one account cannot fill the disk or the database.

Limits apply to creating NEW items; updating an existing one is always allowed. Each is
configurable and ``0`` means unlimited:

    ELEVADR_MAX_SAVED_REPORTS          default 1000
    ELEVADR_MAX_CONTEXT_PROFILES       default 100
    ELEVADR_MAX_TOPOLOGY_QUERIES       default 100   (the list view shows 100)
    ELEVADR_MAX_TOPOLOGY_COMPARISONS   default 100   (the list view shows 100)
"""
from __future__ import annotations

import os
import threading
from typing import Any

# Held around "check the cap, then write" so concurrent saves cannot both pass the same check.
SAVE_LOCK = threading.RLock()

MAX_PROFILE_BYTES = 8 * 1024 * 1024
MAX_NOTES_BYTES = 2 * 1024 * 1024


class SavedItemLimitError(ValueError):
    """A per-user cap on saved items or on the size of one item was reached."""


def limit_from_env(name: str, default: int) -> int:
    """Read a non-negative integer limit; unparseable values fall back to the default."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def _count(collection: Any, query: dict[str, Any]) -> int:
    counter = getattr(collection, "count_documents", None)
    if callable(counter):  # real MongoDB collections
        return int(counter(query))
    # Minimal collection stand-ins only offer find(): count what it yields, tolerating cursors that are
    # only usable through .limit().
    cursor = collection.find(query)
    limiter = getattr(cursor, "limit", None)
    rows = limiter(1_000_000) if callable(limiter) else cursor
    return sum(1 for _ in rows)


def ensure_room(
    collection: Any, owner_query: dict[str, Any], item_query: dict[str, Any], *, limit: int, label: str
) -> None:
    """Refuse to create a new item when the owner already holds ``limit`` of them."""
    if limit <= 0:
        return
    if _count(collection, item_query) > 0:
        return  # an update of something already saved never needs new room
    if _count(collection, owner_query) >= limit:
        raise SavedItemLimitError(
            f"You have reached the limit of {limit} saved {label}. Delete some before saving more."
        )
