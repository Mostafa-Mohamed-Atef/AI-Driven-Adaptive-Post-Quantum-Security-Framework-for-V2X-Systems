"""ST-GAT must ignore padded time steps and empty neighbour slots."""

import numpy as np
import pytest

tf = pytest.importorskip("tensorflow")
from ids.experiments.stgat import MAX_NEIGHBORS, build_stgat  # noqa: E402

L, F, NF, W = 20, 21, 28, 85


@pytest.fixture(scope="module")
def model():
    tf.random.set_seed(0)
    return build_stgat(L, F, NF, W, dropout=0.0)


def inputs(rng, n_real=20, n_nbr=3, b=2):
    seq = rng.normal(size=(b, L, F)).astype("float32")
    mask = np.zeros((b, L), "float32")
    mask[:, L - n_real:] = 1
    seq[:, :L - n_real] = 0
    nbr = rng.normal(size=(b, MAX_NEIGHBORS, NF)).astype("float32")
    adj = np.zeros((b, MAX_NEIGHBORS), "float32")
    adj[:, :n_nbr] = 1
    nbr[:, n_nbr:] = 0
    return [seq, mask, nbr, adj, rng.normal(size=(b, W)).astype("float32")]


def test_shapes_and_range(model):
    out = model(inputs(np.random.default_rng(0))).numpy()
    assert out.shape == (2, 1) and np.all((out >= 0) & (out <= 1))


def test_padded_steps_do_not_matter(model):
    x = inputs(np.random.default_rng(1), n_real=12)
    y = [a.copy() for a in x]
    y[0][:, :8] = np.random.default_rng(2).normal(size=(2, 8, F))     # garbage in the padded steps
    np.testing.assert_allclose(model(x).numpy(), model(y).numpy(), atol=1e-5)


def test_empty_neighbour_slots_do_not_matter(model):
    x = inputs(np.random.default_rng(3), n_nbr=2)
    y = [a.copy() for a in x]
    y[2][:, 2:] = np.random.default_rng(4).normal(size=(2, MAX_NEIGHBORS - 2, NF))
    np.testing.assert_allclose(model(x).numpy(), model(y).numpy(), atol=1e-5)


def test_vehicle_without_neighbours_gets_a_finite_score(model):
    out = model(inputs(np.random.default_rng(5), n_nbr=0)).numpy()
    assert np.all(np.isfinite(out))
    nog = build_stgat(L, F, NF, W, use_graph=False)
    assert nog(inputs(np.random.default_rng(5))).shape == (2, 1)


def test_neighbour_index_uses_recent_nearby_other_vehicles():
    from ids.experiments.stgat import neighbor_index
    #            a0    b0     c0 (far)  a1    b1 (stale for a2? no: 1.0 s)  a2
    x = np.array([0.0, 10.0, 1000.0, 20.0, 30.0, 40.0])
    y = np.zeros(6)
    t = np.array([0.0, 0.1, 0.2, 1.0, 1.1, 3.0])
    s = np.array(["a", "b", "c", "a", "b", "a"])
    out = neighbor_index(x, y, t, s, np.array(["S"] * 6), max_neighbors=2)
    assert list(out[0]) == [-1, -1]          # nobody heard before
    assert list(out[1]) == [0, -1]           # a0 is 10 m away; c not yet heard
    assert list(out[3]) == [1, -1]           # b0 (10 m); c0 out of range; own a0 excluded
    assert list(out[4]) == [3, -1]           # a1, the latest message of a
    assert list(out[5]) == [-1, -1]          # everything older than 1.5 s
