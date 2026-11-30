"""
Bounded per-pseudonym state.

Every per-vehicle structure in the IDS lives in a `VehicleTable`, so an
attacker who rotates through random IDs cannot grow memory without bound:
entries expire after `ttl` seconds of silence and the table is capped at
`max_size` entries (least recently seen evicted first).
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Callable, Generic, Iterator, TypeVar

from ids import config

V = TypeVar("V")


class VehicleTable(Generic[V]):
    def __init__(self, factory: Callable[[], V],
                 ttl: float = config.VEHICLE_TTL_S,
                 max_size: int = config.MAX_TRACKED_VEHICLES,
                 on_evict: Callable[[str, V], None] | None = None):
        self._factory = factory
        self._ttl = ttl
        self._max = max_size
        self._on_evict = on_evict
        self._items: OrderedDict[str, tuple[float, V]] = OrderedDict()

    def touch(self, key: str, now: float) -> V:
        """Return the entry for `key` (creating it) and mark it seen at `now`."""
        if key in self._items:
            _, value = self._items.pop(key)
        else:
            value = self._factory()
        self._items[key] = (now, value)
        self._evict(now)
        return value

    def get(self, key: str) -> V | None:
        item = self._items.get(key)
        return item[1] if item else None

    def _evict(self, now: float) -> None:
        while self._items:
            key, (seen, value) = next(iter(self._items.items()))
            if len(self._items) > self._max or now - seen > self._ttl:
                del self._items[key]
                if self._on_evict:
                    self._on_evict(key, value)
            else:
                break

    def purge(self, now: float) -> None:
        self._evict(now)

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, key: str) -> bool:
        return key in self._items

    def items(self) -> Iterator[tuple[str, V]]:
        for key, (_, value) in self._items.items():
            yield key, value
