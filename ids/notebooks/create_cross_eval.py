import json

def create_markdown_cell(source):
    return {
        "cell_type": "markdown",
        "metadata": {},
        "source": [line + '\n' for line in source.split('\n')]
    }

def create_code_cell(source):
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": [],
        "source": [line + '\n' for line in source.split('\n')]
    }

nb = {
 "cells": [],
 "metadata": {
  "kernelspec": {
   "display_name": "Python 3 (ipykernel)",
   "language": "python",
   "name": "python3"
  },
  "language_info": {
   "codemirror_mode": {
    "name": "ipython",
    "version": 3
   },
   "file_extension": ".py",
   "mimetype": "text/x-python",
   "name": "python",
   "nbconvert_exporter": "python",
   "pygments_lexer": "ipython3",
   "version": "3.10.12"
  }
 },
 "nbformat": 4,
 "nbformat_minor": 4
}

nb["cells"].append(create_markdown_cell("# ST-GAT Sensitivity & Cross-Scenario Evaluation\nThis notebook performs sensitivity analysis on window size, neighbour count, and decision threshold."))

nb["cells"].append(create_code_cell("""import os, time, json, joblib, math
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import f1_score, precision_score, recall_score, matthews_corrcoef
import tensorflow as tf
from tensorflow import keras

print(f'TensorFlow {tf.__version__}')

# ── Paths ─────────────────────────────────────────────────────────────────────
VEREMI_NG_PATH = '/content/drive/MyDrive/veremi_ng_train.csv'
OUTPUT_DIR     = '/content/drive/MyDrive/V2X_IDS_STGAT'

# ── Fixed Config ─────────────────────────────────────────────────────────────
STRIDE       = 3
FEAT_DIM     = 15
W_FEAT       = 8
COMM_RANGE_M = 300.0
SPATIAL_GRID_M = 300.0
TIME_BIN_S   = 0.5

print('Loading dataset...')
df = pd.read_csv(VEREMI_NG_PATH)

# Feature engineering (from main.ipynb)
df = df.sort_values(['sender_id', 'rcvTime']).reset_index(drop=True)
g  = df.groupby('sender_id', sort=False)
dt       = g['rcvTime'].diff().clip(lower=0.05)
dx       = g['pos_x'].diff()
dy       = g['pos_y'].diff()
spd_prev = g['spd'].shift(1)

exp_dx = spd_prev * np.cos(df['hed']) * dt
exp_dy = spd_prev * np.sin(df['hed']) * dt
df['kinematic_error'] = np.sqrt((dx - exp_dx)**2 + (dy - exp_dy)**2)

pos_spd = np.sqrt(dx**2 + dy**2) / dt
df['speed_consistency'] = (pos_spd - df['spd']).abs()

move_hed = np.arctan2(dy, dx)
raw_diff = ((move_hed - df['hed']) % (2 * np.pi))
df['heading_consistency'] = np.minimum(raw_diff, 2 * np.pi - raw_diff)

df['accel_consistency'] = ((df['spd'] - spd_prev) / dt - df['acl']).abs()

df['_gx'] = (df['pos_x'] / SPATIAL_GRID_M).round().astype(int)
df['_gy'] = (df['pos_y'] / SPATIAL_GRID_M).round().astype(int)
df['_tb'] = (df['rcvTime'] / TIME_BIN_S).round().astype(int)
df['spatial_density'] = df.groupby(['_tb', '_gx', '_gy'])['sender_id'].transform('nunique').astype(np.float32)
df.drop(columns=['_gx', '_gy', '_tb'], inplace=True)

NEW_COLS = ['kinematic_error', 'speed_consistency', 'heading_consistency', 'accel_consistency', 'spatial_density']
df[NEW_COLS] = df[NEW_COLS].fillna(0).clip(upper=1e4)

FEATURE_COLS = [
    'pos_x', 'pos_y', 'spd', 'hed', 'acl',
    'inter_msg_gap', 'pos_noise_mag', 'spd_noise', 'hed_noise', 'acl_noise',
    'kinematic_error', 'speed_consistency', 'heading_consistency',
    'accel_consistency', 'spatial_density'
]
"""))


nb["cells"].append(create_markdown_cell("## 1. Dataset Builder Function"))

nb["cells"].append(create_code_cell("""# Extracted builder function for re-evaluating with different params
def build_eval_dataset(df, window_size, max_neighbors):
    X_raw = df[FEATURE_COLS].fillna(0).values.astype(np.float32)
    at_vals = df['attack_type'].values
    sids_arr = df['sender_id'].values
    sid_codes = pd.factorize(sids_arr)[0].astype(np.int32)
    
    # Simple window generation without full train/val split (just for evaluation)
    N = len(df)
    MID = window_size // 2
    
    t_bins_arr = (df['rcvTime'].values / TIME_BIN_S).astype(np.int32)
    gx_arr     = (df['pos_x'].values   / SPATIAL_GRID_M).astype(np.int32)
    gy_arr     = (df['pos_y'].values   / SPATIAL_GRID_M).astype(np.int32)
    at_codes   = pd.factorize(at_vals)[0].astype(np.int64)

    _sort_key = np.lexsort((df['rcvTime'].values, at_codes, sid_codes.astype(np.int64)))
    _g        = sid_codes[_sort_key].astype(np.int64) * 100_000 + at_codes[_sort_key]
    _b        = np.flatnonzero(np.diff(_g)) + 1
    _starts   = np.concatenate([[0], _b])
    _ends     = np.concatenate([_b, [N]])

    window_meta = []
    for s, e in zip(_starts.tolist(), _ends.tolist()):
        n_msg = e - s
        if n_msg < window_size: continue
        ridxs = _sort_key[s:e]
        atype = at_vals[ridxs[0]]
        for i in range(0, n_msg - window_size + 1, STRIDE):
            win = ridxs[i : i + window_size]
            lbl = 0.0 if atype == 'normal' else 1.0
            window_meta.append((win, int(win[MID]), lbl, atype))

    # Grid index for neighbors
    _key  = (t_bins_arr.astype(np.int64) * 100_000_000 + gx_arr.astype(np.int64) * 10_000 + gy_arr.astype(np.int64))
    _ord  = np.argsort(_key, kind='stable')
    _kord = _key[_ord]
    _bnd  = np.flatnonzero(np.diff(_kord)) + 1
    _sg   = np.concatenate([[0], _bnd]).tolist()
    _eg   = np.concatenate([_bnd, [N]]).tolist()
    grid_index = {int(_kord[s]): _ord[s:e] for s, e in zip(_sg, _eg)}

    win_ridxs_all = np.array([m[0] for m in window_meta])
    mid_ridxs     = np.array([m[1] for m in window_meta], dtype=np.int64)
    y_seqs        = np.array([m[2] for m in window_meta], dtype=np.float32)

    # Subsample for evaluation speed (take 20% of windows for sensitivity)
    rng = np.random.default_rng(42)
    eval_mask = rng.choice([False, True], size=len(y_seqs), p=[0.8, 0.2])
    
    win_ridxs_all = win_ridxs_all[eval_mask]
    mid_ridxs = mid_ridxs[eval_mask]
    y_seqs = y_seqs[eval_mask]
    
    X_seqs = X_raw[win_ridxs_all].astype(np.float32)
    n_unique = len(mid_ridxs)
    
    # Vectorized neighbor lookup
    t_m_all  = t_bins_arr[mid_ridxs].astype(np.int64)
    gx_m_all = gx_arr[mid_ridxs].astype(np.int64)
    gy_m_all = gy_arr[mid_ridxs].astype(np.int64)
    sc_m_all = sid_codes[mid_ridxs]
    
    offsets = np.array([(dt, dgx, dgy) for dt in (-1,0,1) for dgx in (-1,0,1) for dgy in (-1,0,1)], dtype=np.int64)
    all_keys = ((t_m_all[:, None] + offsets[None, :, 0]) * 100_000_000 +
                (gx_m_all[:, None] + offsets[None, :, 1]) * 10_000 +
                (gy_m_all[:, None] + offsets[None, :, 2]))

    X_nbrs = np.zeros((n_unique, max_neighbors, FEAT_DIM), dtype=np.float32)
    X_adjs = np.zeros((n_unique, max_neighbors), dtype=np.float32)

    for j in range(n_unique):
        valid_keys = [k for k in all_keys[j] if k in grid_index]
        if not valid_keys: continue
        cands = np.concatenate([grid_index[k] for k in valid_keys])
        cands = cands[sid_codes[cands] != sc_m_all[j]]
        cands = np.unique(cands)
        if len(cands) > 0:
            if len(cands) > max_neighbors: cands = cands[:max_neighbors]
            k_len = len(cands)
            X_nbrs[j, :k_len] = X_raw[cands]
            X_adjs[j, :k_len] = 1.0

    scaler = joblib.load(f'{OUTPUT_DIR}/scaler.pkl')
    X_seqs = scaler.transform(X_seqs.reshape(-1, FEAT_DIM)).reshape(X_seqs.shape)
    X_nbrs = scaler.transform(X_nbrs.reshape(-1, FEAT_DIM)).reshape(X_nbrs.shape)

    w = np.empty((len(X_seqs), W_FEAT), dtype=np.float32)
    w[:, 0] = X_seqs[:, :, 5].max(axis=1)
    w[:, 1] = X_seqs[:, :, 5].std(axis=1)
    w[:, 2] = X_seqs[:, :, 5].mean(axis=1)
    w[:, 3] = X_seqs[:, :, 10].max(axis=1)
    w[:, 4] = X_seqs[:, :, 6].max(axis=1)
    w[:, 5] = X_seqs[:, :, 13].max(axis=1)
    w[:, 6] = X_seqs[:, :, 12].max(axis=1)
    w[:, 7] = X_seqs[:, :, 14].max(axis=1)
    
    return [X_seqs, X_nbrs, X_adjs, w], y_seqs
"""))

nb["cells"].append(create_markdown_cell("## 2. Threshold Sensitivity"))
nb["cells"].append(create_code_cell("""print('Loading base model...')
# Load base model trained with W=20, K=8
try:
    stgat = keras.models.load_model(f'{OUTPUT_DIR}/stgat_final.keras', compile=False)
except:
    print("Model not found. Run main.ipynb first.")
    
# Generate evaluation dataset for base parameters
print('Generating eval dataset...')
base_X, base_y = build_eval_dataset(df, window_size=20, max_neighbors=8)
print('Predicting...')
base_probs = stgat.predict(base_X, batch_size=256, verbose=0).flatten()

thresholds = np.linspace(0.1, 0.9, 50)
f1s, precs, recs = [], [], []

for t in thresholds:
    preds = (base_probs >= t).astype(int)
    f1s.append(f1_score(base_y, preds, zero_division=0))
    precs.append(precision_score(base_y, preds, zero_division=0))
    recs.append(recall_score(base_y, preds, zero_division=0))

plt.figure(figsize=(8, 5))
plt.plot(thresholds, f1s, label='F1 Score', lw=2)
plt.plot(thresholds, precs, label='Precision', lw=2)
plt.plot(thresholds, recs, label='Recall', lw=2)
plt.xlabel('Threshold')
plt.ylabel('Score')
plt.title('Threshold Sensitivity Analysis')
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(f'{OUTPUT_DIR}/sens_threshold.png', dpi=150)
plt.show()
"""))

nb["cells"].append(create_markdown_cell("## 3. Window Size Sensitivity\nNote: Running this will require re-building the dataset and re-training for each window size to be perfectly accurate. Here we evaluate if a model trained on W=20 can zero-shot generalize to sequences of different lengths (by padding/truncating)."))
nb["cells"].append(create_code_cell("""# For proper evaluation, the model needs to handle different sequence lengths.
# Our ST-GAT model uses GlobalAveragePooling1D, so it *can* handle variable length sequences!
# Let's test W in {5, 10, 15, 20, 25, 30}

window_sizes = [5, 10, 15, 20, 25, 30]
w_f1s, w_mccs = [], []

for w in window_sizes:
    print(f'Testing Window Size = {w}...')
    w_X, w_y = build_eval_dataset(df, window_size=w, max_neighbors=8)
    probs = stgat.predict(w_X, batch_size=256, verbose=0).flatten()
    # Find best threshold for this w
    best_t, best_f1 = 0.5, 0
    for t in np.linspace(0.1, 0.9, 10):
        f = f1_score(w_y, (probs>=t).astype(int), zero_division=0)
        if f > best_f1: best_f1, best_t = f, t
            
    preds = (probs >= best_t).astype(int)
    w_f1s.append(f1_score(w_y, preds, zero_division=0))
    w_mccs.append(matthews_corrcoef(w_y, preds))

plt.figure(figsize=(7, 4))
plt.plot(window_sizes, w_f1s, marker='o', label='F1 Score')
plt.plot(window_sizes, w_mccs, marker='s', label='MCC')
plt.xlabel('Window Size (W)')
plt.ylabel('Score')
plt.title('Window Size Sensitivity (Zero-shot)')
plt.xticks(window_sizes)
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(f'{OUTPUT_DIR}/sens_window.png', dpi=150)
plt.show()
"""))

nb["cells"].append(create_markdown_cell("## 4. Neighbour Count Sensitivity"))
nb["cells"].append(create_code_cell("""# Test K in {2, 4, 8, 12, 16}
# The model expects max_neighbors=8. For K < 8, we can mask. For K > 8, we need to rebuild model or truncate.
# Since model expects 8, we will test K in {0, 2, 4, 6, 8} by zeroing out the neighbors beyond K.

neighbor_counts = [0, 2, 4, 6, 8]
k_f1s, k_mccs = [], []

for k in neighbor_counts:
    print(f'Testing Neighbor Count = {k}...')
    # Use base_X
    mod_X = list(base_X)
    # mod_X[1] is X_nbrs (N, 8, 15), mod_X[2] is X_adjs (N, 8)
    
    # Create copies
    X_nbrs_k = np.copy(mod_X[1])
    X_adjs_k = np.copy(mod_X[2])
    
    if k < 8:
        X_nbrs_k[:, k:, :] = 0.0
        X_adjs_k[:, k:] = 0.0
        
    mod_X[1] = X_nbrs_k
    mod_X[2] = X_adjs_k
    
    probs = stgat.predict(mod_X, batch_size=256, verbose=0).flatten()
    best_t, best_f1 = 0.5, 0
    for t in np.linspace(0.1, 0.9, 10):
        f = f1_score(base_y, (probs>=t).astype(int), zero_division=0)
        if f > best_f1: best_f1, best_t = f, t
            
    preds = (probs >= best_t).astype(int)
    k_f1s.append(f1_score(base_y, preds, zero_division=0))
    k_mccs.append(matthews_corrcoef(base_y, preds))

plt.figure(figsize=(7, 4))
plt.plot(neighbor_counts, k_f1s, marker='o', label='F1 Score')
plt.plot(neighbor_counts, k_mccs, marker='s', label='MCC')
plt.xlabel('Max Neighbors (K)')
plt.ylabel('Score')
plt.title('Neighbour Count Sensitivity')
plt.xticks(neighbor_counts)
plt.legend()
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig(f'{OUTPUT_DIR}/sens_neighbor.png', dpi=150)
plt.show()
"""))

with open('cross_scenario_eval.ipynb', 'w', encoding='utf-8') as f:
    json.dump(nb, f, indent=1)

print('Generated cross_scenario_eval.ipynb')
