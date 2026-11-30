"""The Mamba block must be causal and must ignore left padding."""

import numpy as np
import pytest

tf = pytest.importorskip("tensorflow")
from ids.experiments.mamba import MambaBlock, build_mamba_classifier  # noqa: E402


@pytest.fixture(scope="module")
def block():
    tf.random.set_seed(0)
    return MambaBlock(16, d_state=8)


def test_causal(block):
    x = tf.random.normal((2, 20, 16))
    later_changed = tf.concat([x[:, :10], tf.random.normal((2, 10, 16))], axis=1)
    ones = tf.ones((2, 20))
    np.testing.assert_allclose(block(x, pad_mask=ones)[:, :10], block(later_changed, pad_mask=ones)[:, :10], atol=1e-5)


def test_padding_does_not_reach_the_state(block):
    real = tf.random.normal((2, 15, 16))
    mask = tf.concat([tf.zeros((2, 5)), tf.ones((2, 15))], axis=1)
    a = block(tf.concat([tf.random.normal((2, 5, 16)), real], 1), pad_mask=mask)
    b = block(tf.concat([tf.random.normal((2, 5, 16)), real], 1), pad_mask=mask)
    # the causal conv (kernel 4) still sees the last 3 padded inputs; the SSM state does not
    np.testing.assert_allclose(a[:, 9:], b[:, 9:], atol=1e-4)


def test_classifier_shapes():
    m = build_mamba_classifier(20, 21, n_window_features=85)
    out = m([np.zeros((3, 20, 21), "float32"), np.ones((3, 20), "float32"), np.zeros((3, 85), "float32")])
    assert out.shape == (3, 1) and np.all((out.numpy() >= 0) & (out.numpy() <= 1))
