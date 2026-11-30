from ids.core.state import VehicleTable


def test_ttl_and_capacity_eviction():
    evicted = []
    t = VehicleTable(dict, ttl=10.0, max_size=3, on_evict=lambda k, v: evicted.append(k))
    for i, key in enumerate("abc"):
        t.touch(key, now=float(i))
    t.touch("d", now=3.0)                 # over capacity -> least recently seen ("a") goes
    assert "a" not in t and len(t) == 3
    t.touch("b", now=4.0)                 # refresh b
    t.purge(now=13.5)                     # c (seen at 2) and d (seen at 3) expire; b (4) stays
    assert list(k for k, _ in t.items()) == ["b"]
    assert evicted == ["a", "c", "d"]


def test_touch_returns_same_object():
    t = VehicleTable(list)
    t.touch("x", 0.0).append(1)
    assert t.touch("x", 1.0) == [1]
