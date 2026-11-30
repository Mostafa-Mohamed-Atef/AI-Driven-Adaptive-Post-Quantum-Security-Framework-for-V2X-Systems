"""
Mamba (selective state-space model) for V2X misbehaviour detection, in Keras.

A pure TensorFlow implementation of the Mamba block (Gu & Dao, 2023, "Mamba:
Linear-Time Sequence Modeling with Selective State Spaces"). The reference
`mamba-ssm` package needs CUDA kernels; sequences here are short (the last
20 messages of a vehicle), so a plain recurrent scan on CPU is enough.

Block (pre-norm, residual):

    x ─ RMSNorm ─ Linear ─┬─ u ─ causal depthwise Conv1D ─ SiLU ─ selective SSM ─┐
                          └─ z ─────────────────────────────────────── SiLU ─────× ─ Linear ─ + x

Selective SSM, per channel e and state n (all parameters input-dependent):

    Δ_t = softplus(W_Δ u_t + b_Δ)          (step size, per channel)
    B_t = W_B u_t,  C_t = W_C u_t          (input / output projections, per state)
    h_t = exp(Δ_t A) ⊙ h_{t-1} + Δ_t B_t u_t
    y_t = C_t · h_t + D ⊙ u_t              A = -exp(A_log) < 0 (stable)

Padding: sequences are left-padded. At padded steps Δ is forced to 0, so the
state passes through unchanged and padding carries no information.
"""

from __future__ import annotations

import math

import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers


class RMSNorm(layers.Layer):
    def __init__(self, eps: float = 1e-5, **kw):
        super().__init__(**kw)
        self.eps = eps

    def build(self, shape):
        self.scale = self.add_weight(name="scale", shape=(shape[-1],), initializer="ones")

    def call(self, x):
        return x * tf.math.rsqrt(tf.reduce_mean(tf.square(x), axis=-1, keepdims=True) + self.eps) * self.scale

    def get_config(self):
        return {**super().get_config(), "eps": self.eps}


class MambaBlock(layers.Layer):
    def __init__(self, d_model: int, d_state: int = 16, expand: int = 2, d_conv: int = 4, **kw):
        super().__init__(**kw)
        self.d_model, self.d_state, self.expand, self.d_conv = d_model, d_state, expand, d_conv
        self.d_inner = expand * d_model
        self.dt_rank = math.ceil(d_model / 16)

    def build(self, shape):
        E, N, R = self.d_inner, self.d_state, self.dt_rank
        self.norm = RMSNorm()
        self.in_proj = layers.Dense(2 * E, use_bias=False)
        self.conv = layers.Conv1D(E, self.d_conv, padding="causal", groups=E)     # depthwise, causal
        self.x_proj = layers.Dense(R + 2 * N, use_bias=False)                    # -> Δ (low rank), B, C
        self.dt_proj = layers.Dense(E, bias_initializer=keras.initializers.Constant(
            math.log(math.expm1(0.01))))                                         # softplus(b) ≈ 0.01 at init
        self.out_proj = layers.Dense(self.d_model, use_bias=False)
        # S4D-real initialisation: A[:, n] = -(n + 1)
        a = tf.tile(tf.range(1, N + 1, dtype=tf.float32)[None, :], [E, 1])
        self.A_log = self.add_weight(name="A_log", shape=(E, N),
                                     initializer=keras.initializers.Constant(tf.math.log(a).numpy()))
        self.D = self.add_weight(name="D", shape=(E,), initializer="ones")

    def selective_scan(self, u, delta, B, C):
        """u, delta: (b, L, E); B, C: (b, L, N) -> y: (b, L, E).

        The recurrence is unrolled over the (short, static) sequence length:
        on CPU this is several times faster than tf.scan, and only the running
        state (b, E, N) is kept instead of all L states.
        """
        A = -tf.exp(self.A_log)                                                  # (E, N)
        h = tf.zeros_like(u[:, 0, :, None] * B[:, 0, None, :])                   # (b, E, N)
        ys = []
        for t in range(u.shape[1]):
            d = delta[:, t, :, None]                                             # (b, E, 1)
            h = tf.exp(d * A) * h + d * B[:, t, None, :] * u[:, t, :, None]
            ys.append(tf.reduce_sum(h * C[:, t, None, :], axis=-1))              # (b, E)
        return tf.stack(ys, axis=1) + u * self.D

    def call(self, x, pad_mask=None):
        N, R = self.d_state, self.dt_rank
        u, z = tf.split(self.in_proj(self.norm(x)), 2, axis=-1)
        u = tf.nn.silu(self.conv(u))
        dbc = self.x_proj(u)
        delta = tf.nn.softplus(self.dt_proj(dbc[..., :R]))
        if pad_mask is not None:                   # padded steps: Δ = 0 -> state unchanged
            delta = delta * tf.cast(pad_mask, delta.dtype)[..., None]
        B, C = dbc[..., R:R + N], dbc[..., R + N:]
        y = self.selective_scan(u, delta, B, C) * tf.nn.silu(z)
        return x + self.out_proj(y)

    def get_config(self):
        return {**super().get_config(), "d_model": self.d_model, "d_state": self.d_state,
                "expand": self.expand, "d_conv": self.d_conv}


def build_mamba_classifier(seq_len: int, n_features: int, d_model: int = 32, n_layers: int = 2,
                           d_state: int = 8, n_window_features: int = 0) -> keras.Model:
    """Binary classifier over a vehicle's last `seq_len` message vectors.

    Inputs: `seq` (b, L, F), `mask` (b, L) with 1 for real messages, and optionally
    `window` (b, n_window_features) — the engineered window aggregates, for the
    hybrid "Mamba + features" variant. The representation of the last (current)
    message feeds the head.
    """
    seq = keras.Input((seq_len, n_features), name="seq")
    mask = keras.Input((seq_len,), name="mask")
    x = layers.Dense(d_model)(seq)
    for i in range(n_layers):
        x = MambaBlock(d_model, d_state=d_state, name=f"mamba_{i}")(x, pad_mask=mask)
    h = RMSNorm()(x[:, -1, :])
    inputs = [seq, mask]
    if n_window_features:
        window = keras.Input((n_window_features,), name="window")
        h = layers.Concatenate()([h, layers.Dense(64, activation="relu")(window)])
        inputs.append(window)
    h = layers.Dense(32, activation="relu")(h)
    out = layers.Dense(1, activation="sigmoid")(h)
    return keras.Model(inputs, out, name="mamba_ids")
