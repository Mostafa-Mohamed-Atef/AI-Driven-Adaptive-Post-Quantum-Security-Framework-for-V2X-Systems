"""
ST-GAT (spatio-temporal graph attention) for V2X misbehaviour detection, in Keras.

The four-stream architecture of the team's earlier notebook
(ids/notebooks/main.ipynb, cell 10), re-implemented so that it can be trained
on the same data, features and vehicle splits as every other model here
(the notebook's own results are invalid: see ids/docs/audit.md, section N):

  Stream A  temporal Transformer over the vehicle's last `seq_len` message
            feature vectors (padded steps masked out of attention and pooling)
  Stream B  feature attention (iTransformer-style): the latest message's
            features as tokens
  Stream C  two graph-attention layers: the vehicle's temporal embedding
            attends over its neighbours (vehicles heard recently nearby);
            missing neighbour slots are masked
  Stream D  MLP over the engineered window features
  Fusion    concatenate -> Dense -> Dense -> sigmoid

`use_graph=False` drops Stream C (ablation).
"""

from __future__ import annotations

import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers

# Neighbour definition (same as the IDS: ids/config.py NEIGHBOR_RANGE_M / NEIGHBOR_RECENCY_S)
NEIGHBOR_RANGE_M = 300.0
NEIGHBOR_RECENCY_S = 1.5
MAX_NEIGHBORS = 8
# per-neighbour relative features, followed by the neighbour's own message features
REL_FEATURES = ["dx", "dy", "distance", "neighbor_speed", "speed_diff", "heading_diff", "age"]


def neighbor_index(x, y, t, sender, scenario, max_neighbors: int = MAX_NEIGHBORS,
                   range_m: float = NEIGHBOR_RANGE_M, recency_s: float = NEIGHBOR_RECENCY_S):
    """For every message, the indices of up to `max_neighbors` nearest other
    vehicles' latest messages heard within `recency_s` before it (same
    scenario) and within `range_m` — what the IDS's neighbour table holds at
    that moment. Messages must be time-ordered within each scenario.
    Returns an (n, max_neighbors) int array, -1 for empty slots."""
    import numpy as np
    from collections import deque

    n = len(t)
    out = np.full((n, max_neighbors), -1, np.int64)
    for scen in np.unique(scenario):
        idx = np.flatnonzero(scenario == scen)
        latest, recent = {}, deque()
        for i in idx:
            while recent and t[i] - t[recent[0]] > recency_s:
                j = recent.popleft()
                if latest.get(sender[j]) == j:
                    del latest[sender[j]]
            cands = [j for s, j in latest.items() if s != sender[i]]
            if cands:
                c = np.asarray(cands)
                d = np.hypot(x[c] - x[i], y[c] - y[i])
                keep = c[d <= range_m][np.argsort(d[d <= range_m])][:max_neighbors]
                out[i, :len(keep)] = keep
            latest[sender[i]] = i
            recent.append(i)
    return out


def neighbor_features(rows, nidx, x, y, speed, heading, t, msg_features):
    """Neighbour inputs for messages `rows`: (len(rows), K, len(REL_FEATURES) +
    n_msg_features) and the (len(rows), K) mask. `nidx` is from neighbor_index."""
    import numpy as np

    rows = np.asarray(rows)
    valid = nidx[rows] >= 0
    j = np.where(valid, nidx[rows], 0)
    i = rows[:, None]
    dx, dy = x[j] - x[i], y[j] - y[i]
    hd = (heading[j] - heading[i] + 180.0) % 360.0 - 180.0
    rel = np.stack([dx, dy, np.hypot(dx, dy), speed[j], speed[j] - speed[i], hd, t[i] - t[j]], axis=-1)
    feats = np.concatenate([rel, msg_features[j]], axis=-1).astype(np.float32)
    feats[~valid] = 0.0
    return feats, valid.astype(np.float32)


class MaskedMean(layers.Layer):
    """Mean over time of (b, L, d) using a (b, L) mask of real steps."""

    def call(self, x, mask):
        m = tf.cast(mask, x.dtype)[..., None]
        return tf.reduce_sum(x * m, axis=1) / tf.maximum(tf.reduce_sum(m, axis=1), 1.0)


class KeyMask(layers.Layer):
    """(b, L_keys) 0/1 mask -> (b, n_queries, L_keys) boolean attention mask."""

    def __init__(self, n_queries=None, **kw):
        super().__init__(**kw)
        self.n_queries = n_queries

    def call(self, mask):
        m = tf.cast(mask, tf.bool)[:, None, :]
        n = self.n_queries or tf.shape(mask)[1]
        return tf.tile(m, [1, n, 1])


def build_stgat(seq_len: int, n_features: int, n_neighbor_features: int, n_window_features: int,
                max_neighbors: int = MAX_NEIGHBORS, d_model: int = 64, num_heads: int = 4,
                ff_dim: int = 128, num_blocks: int = 2, dropout: float = 0.1,
                use_graph: bool = True) -> keras.Model:
    seq = keras.Input((seq_len, n_features), name="seq")
    mask = keras.Input((seq_len,), name="mask")
    nbr = keras.Input((max_neighbors, n_neighbor_features), name="nbr")
    adj = keras.Input((max_neighbors,), name="adj")
    window = keras.Input((n_window_features,), name="window")

    # Stream A: temporal Transformer (padding masked)
    ta = layers.LayerNormalization()(layers.Dense(d_model, name="t_proj")(seq))
    self_mask = KeyMask(name="t_mask")(mask)
    for b in range(num_blocks):
        attn = layers.MultiHeadAttention(num_heads, d_model // num_heads, name=f"t_mha_{b}")(
            ta, ta, attention_mask=self_mask)
        ta = layers.LayerNormalization(name=f"t_ln1_{b}")(ta + layers.Dropout(dropout)(attn))
        ff = layers.Dense(d_model, name=f"t_ff2_{b}")(layers.Dense(ff_dim, activation="gelu", name=f"t_ff1_{b}")(ta))
        ta = layers.LayerNormalization(name=f"t_ln2_{b}")(ta + layers.Dropout(dropout)(ff))
    temporal = MaskedMean(name="t_pool")(ta, mask)                                  # (b, d)

    # Stream B: feature attention over the latest message (last step is always real)
    d_feat = d_model // 2
    last = layers.Lambda(lambda z: z[:, -1, :], name="last_msg")(seq)
    fb = layers.Dense(d_feat, name="f_proj")(layers.Reshape((n_features, 1))(last))
    fb = layers.LayerNormalization(name="f_ln")(fb + layers.MultiHeadAttention(2, d_feat // 2, name="f_mha")(fb, fb))
    feature = layers.GlobalAveragePooling1D(name="f_pool")(fb)                      # (b, d/2)

    parts = [temporal, feature]
    if use_graph:
        # Stream C: 2-layer graph attention; the vehicle queries its neighbours.
        # A vehicle with no neighbour gets a zero graph context (mask -> no keys).
        nb = layers.Dense(d_model, name="n_proj")(nbr)
        key_mask = KeyMask(1, name="g_mask")(adj)
        has_nbr = layers.Lambda(lambda a: tf.cast(tf.reduce_any(a > 0, axis=1, keepdims=True), tf.float32),
                                name="has_nbr")(adj)
        h = temporal
        for g in (1, 2):
            q = layers.Reshape((1, d_model))(h)
            out = layers.MultiHeadAttention(num_heads, d_model // num_heads, name=f"g_mha_{g}")(
                q, nb, attention_mask=key_mask)
            out = layers.Reshape((d_model,))(out) * has_nbr
            h = layers.LayerNormalization(name=f"g_ln{g}")(h + out)
        parts.append(h)                                                             # (b, d)

    # Stream D: window aggregates
    agg = layers.Dense(64, activation="gelu", name="agg_fc1")(window)
    agg = layers.Dense(64, activation="gelu", name="agg_fc2")(layers.Dropout(dropout)(agg))
    parts.append(agg)

    x = layers.Concatenate(name="fusion")(parts)
    x = layers.Dropout(dropout)(layers.Dense(d_model, activation="gelu", name="fc1")(x))
    x = layers.Dropout(dropout)(layers.Dense(32, activation="gelu", name="fc2")(x))
    out = layers.Dense(1, activation="sigmoid", name="score")(x)
    return keras.Model([seq, mask, nbr, adj, window], out, name="st_gat" if use_graph else "st_gat_no_graph")
