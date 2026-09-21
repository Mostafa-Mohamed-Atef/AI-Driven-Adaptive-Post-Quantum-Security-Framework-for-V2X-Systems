import json

notebook_path = 'main.ipynb'
with open(notebook_path, 'r', encoding='utf-8') as f:
    nb = json.load(f)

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

new_cells = []

# Cell 16 - Baselines
new_cells.append(create_markdown_cell("## 16. Baseline Comparisons (RF, XGBoost, LSTM, CNN, MLP)"))
new_cells.append(create_code_cell("""# Cell 16 — Baseline Comparisons
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, accuracy_score, precision_score, recall_score, roc_auc_score

print('=== BASELINE MODELS EVALUATION ===')
baseline_results = {}

# Flatten sequences for tree-based models and MLP
X_tr_flat = X_seq_tr.reshape(X_seq_tr.shape[0], -1)
X_te_flat = X_seq_te.reshape(X_seq_te.shape[0], -1)

# 1. Random Forest
print('Training Random Forest...')
rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1, class_weight='balanced')
rf.fit(X_tr_flat, y_tr)
rf_preds = rf.predict(X_te_flat)
rf_probs = rf.predict_proba(X_te_flat)[:, 1]
baseline_results['Random Forest'] = {
    'Accuracy': accuracy_score(y_te, rf_preds),
    'Precision': precision_score(y_te, rf_preds, zero_division=0),
    'Recall': recall_score(y_te, rf_preds, zero_division=0),
    'F1': f1_score(y_te, rf_preds, zero_division=0),
    'AUC': roc_auc_score(y_te, rf_probs),
    'preds': rf_preds
}

# 2. XGBoost
print('Training XGBoost...')
scale_pos_weight = (y_tr == 0).sum() / max((y_tr == 1).sum(), 1)
xgb_model = xgb.XGBClassifier(n_estimators=100, random_state=42, scale_pos_weight=scale_pos_weight, n_jobs=-1)
xgb_model.fit(X_tr_flat, y_tr)
xgb_preds = xgb_model.predict(X_te_flat)
xgb_probs = xgb_model.predict_proba(X_te_flat)[:, 1]
baseline_results['XGBoost'] = {
    'Accuracy': accuracy_score(y_te, xgb_preds),
    'Precision': precision_score(y_te, xgb_preds, zero_division=0),
    'Recall': recall_score(y_te, xgb_preds, zero_division=0),
    'F1': f1_score(y_te, xgb_preds, zero_division=0),
    'AUC': roc_auc_score(y_te, xgb_probs),
    'preds': xgb_preds
}

# 3. MLP Baseline
print('Training MLP...')
mlp_inp = layers.Input(shape=(X_tr_flat.shape[1],))
h = layers.Dense(256, activation='relu')(mlp_inp)
h = layers.Dropout(0.3)(h)
h = layers.Dense(128, activation='relu')(h)
mlp_out = layers.Dense(1, activation='sigmoid')(h)
mlp = keras.Model(mlp_inp, mlp_out)
mlp.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
mlp.fit(X_tr_flat, y_tr, epochs=20, batch_size=256, validation_split=0.1, verbose=0, sample_weight=sw)
mlp_probs = mlp.predict(X_te_flat, verbose=0).flatten()
mlp_preds = (mlp_probs > 0.5).astype(int)
baseline_results['MLP'] = {
    'Accuracy': accuracy_score(y_te, mlp_preds),
    'Precision': precision_score(y_te, mlp_preds, zero_division=0),
    'Recall': recall_score(y_te, mlp_preds, zero_division=0),
    'F1': f1_score(y_te, mlp_preds, zero_division=0),
    'AUC': roc_auc_score(y_te, mlp_probs),
    'preds': mlp_preds
}

# 4. Standalone LSTM
print('Training Standalone LSTM...')
lstm_inp = layers.Input(shape=(WINDOW_SIZE, FEAT_DIM))
h = layers.LSTM(128, return_sequences=False)(lstm_inp)
h = layers.Dropout(0.3)(h)
lstm_out = layers.Dense(1, activation='sigmoid')(h)
lstm = keras.Model(lstm_inp, lstm_out)
lstm.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
lstm.fit(X_seq_tr, y_tr, epochs=20, batch_size=256, validation_split=0.1, verbose=0, sample_weight=sw)
lstm_probs = lstm.predict(X_seq_te, verbose=0).flatten()
lstm_preds = (lstm_probs > 0.5).astype(int)
baseline_results['LSTM'] = {
    'Accuracy': accuracy_score(y_te, lstm_preds),
    'Precision': precision_score(y_te, lstm_preds, zero_division=0),
    'Recall': recall_score(y_te, lstm_preds, zero_division=0),
    'F1': f1_score(y_te, lstm_preds, zero_division=0),
    'AUC': roc_auc_score(y_te, lstm_probs),
    'preds': lstm_preds
}

# 5. Standalone CNN (1D)
print('Training Standalone CNN...')
cnn_inp = layers.Input(shape=(WINDOW_SIZE, FEAT_DIM))
h = layers.Conv1D(64, kernel_size=3, activation='relu', padding='same')(cnn_inp)
h = layers.MaxPooling1D(pool_size=2)(h)
h = layers.Conv1D(128, kernel_size=3, activation='relu', padding='same')(h)
h = layers.GlobalMaxPooling1D()(h)
h = layers.Dense(64, activation='relu')(h)
cnn_out = layers.Dense(1, activation='sigmoid')(h)
cnn = keras.Model(cnn_inp, cnn_out)
cnn.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
cnn.fit(X_seq_tr, y_tr, epochs=20, batch_size=256, validation_split=0.1, verbose=0, sample_weight=sw)
cnn_probs = cnn.predict(X_seq_te, verbose=0).flatten()
cnn_preds = (cnn_probs > 0.5).astype(int)
baseline_results['CNN'] = {
    'Accuracy': accuracy_score(y_te, cnn_preds),
    'Precision': precision_score(y_te, cnn_preds, zero_division=0),
    'Recall': recall_score(y_te, cnn_preds, zero_division=0),
    'F1': f1_score(y_te, cnn_preds, zero_division=0),
    'AUC': roc_auc_score(y_te, cnn_probs),
    'preds': cnn_preds
}

# Print Baseline Summary Table
print('-' * 70)
print(f"{'Model':<15} | {'Accuracy':<10} | {'Precision':<10} | {'Recall':<10} | {'F1 Score':<10} | {'AUC':<10}")
print('-' * 70)
for m_name, res in baseline_results.items():
    print(f"{m_name:<15} | {res['Accuracy']:<10.4f} | {res['Precision']:<10.4f} | {res['Recall']:<10.4f} | {res['F1']:<10.4f} | {res['AUC']:<10.4f}")
print('-' * 70)
"""))

# Cell 17 - McNemar's Test
new_cells.append(create_markdown_cell("## 17. Statistical Significance (McNemar's Test)"))
new_cells.append(create_code_cell("""# Cell 17 — McNemar's Test
from statsmodels.stats.contingency_tables import mcnemar

print('=== MCNEMAR\\'S TEST: ST-GAT vs BASELINES ===')
stgat_preds = (scores_stgat >= best_thresh).astype(int)

for m_name, res in baseline_results.items():
    b_preds = res['preds']
    
    # Calculate contingency table
    n00 = sum((stgat_preds == y_te) & (b_preds == y_te))  # Both correct
    n11 = sum((stgat_preds != y_te) & (b_preds != y_te))  # Both incorrect
    n10 = sum((stgat_preds == y_te) & (b_preds != y_te))  # ST-GAT correct, baseline incorrect
    n01 = sum((stgat_preds != y_te) & (b_preds == y_te))  # ST-GAT incorrect, baseline correct
    
    table = [[n00, n01],
             [n10, n11]]
    
    # Run McNemar's test (exact=False for large sample sizes, uses Chi-square)
    result = mcnemar(table, exact=False, correction=True)
    
    print(f"ST-GAT vs {m_name}:")
    print(f"  Contingency Table: ST-GAT only correct: {n10}, {m_name} only correct: {n01}")
    print(f"  p-value: {result.pvalue:.4e}")
    if result.pvalue < 0.05:
        print("  => Significant difference (p < 0.05)")
    else:
        print("  => No significant difference (p >= 0.05)")
    print("-" * 40)
"""))

# Cell 18 - Ablation Studies
new_cells.append(create_markdown_cell("## 18. Ablation Study"))
new_cells.append(create_code_cell("""# Cell 18 — Ablation Study (Zeroing out streams)
print('=== ABLATION STUDY ===')

def evaluate_ablation(name, mod_X):
    probs = stgat.predict(mod_X, batch_size=BATCH_SIZE, verbose=0).flatten()
    preds = (probs >= best_thresh).astype(int)
    f1 = f1_score(y_te, preds, zero_division=0)
    mcc = matthews_corrcoef(y_te, preds)
    print(f"{name:<30}: F1 = {f1:.4f}, MCC = {mcc:.4f}")

# Full model
evaluate_ablation('Full Model', [X_seq_te, X_nbr_te, X_adj_te, X_wagg_te])

# Without Temporal (Stream A) - zero out sequences but keep for stream B
# We can approximate removing a stream by feeding zeros
X_seq_te_zeros = np.zeros_like(X_seq_te)
evaluate_ablation('w/o Temporal & Feature Streams', [X_seq_te_zeros, X_nbr_te, X_adj_te, X_wagg_te])

# Without Graph (Stream C) - zero out neighbors
X_nbr_te_zeros = np.zeros_like(X_nbr_te)
X_adj_te_zeros = np.zeros_like(X_adj_te)
evaluate_ablation('w/o Graph Attn (Stream C)', [X_seq_te, X_nbr_te_zeros, X_adj_te_zeros, X_wagg_te])

# Without Window Aggregates (Stream D) - zero out aggregates
X_wagg_te_zeros = np.zeros_like(X_wagg_te)
evaluate_ablation('w/o Window Aggregates (Stream D)', [X_seq_te, X_nbr_te, X_adj_te, X_wagg_te_zeros])

# To truly ablate architectural components, retraining is required, 
# but zeroing inputs at inference demonstrates how much the fused layer depends on each stream.
"""))

# Cell 19 - Latency Profiling
new_cells.append(create_markdown_cell("## 19. Latency Profiling"))
new_cells.append(create_code_cell("""# Cell 19 — Latency Profiling
import time
print('=== LATENCY PROFILING (PER-SAMPLE) ===')

# Warm up
_ = stgat.predict([X_seq_te[:10], X_nbr_te[:10], X_adj_te[:10], X_wagg_te[:10]], batch_size=10, verbose=0)

num_samples = 1000
latencies = []

# Process individually to simulate online inference
for i in range(num_samples):
    x_s = np.expand_dims(X_seq_te[i], 0)
    x_n = np.expand_dims(X_nbr_te[i], 0)
    x_a = np.expand_dims(X_adj_te[i], 0)
    x_w = np.expand_dims(X_wagg_te[i], 0)
    
    t0 = time.perf_counter()
    _ = stgat([x_s, x_n, x_a, x_w], training=False)
    t1 = time.perf_counter()
    latencies.append((t1 - t0) * 1000)  # ms

latencies = np.array(latencies)
print(f"Evaluated on {num_samples} single samples.")
print(f"Mean Latency : {np.mean(latencies):.2f} ms")
print(f"Median       : {np.median(latencies):.2f} ms")
print(f"95th Percent : {np.percentile(latencies, 95):.2f} ms")
print(f"99th Percent : {np.percentile(latencies, 99):.2f} ms")
print(f"Min Latency  : {np.min(latencies):.2f} ms")
print(f"Max Latency  : {np.max(latencies):.2f} ms")

fig, ax = plt.subplots(figsize=(8, 4))
sns.histplot(latencies, bins=50, kde=True, ax=ax, color='purple')
ax.set_title('Inference Latency Distribution (Batch Size = 1)')
ax.set_xlabel('Latency (ms)')
ax.set_ylabel('Count')
plt.tight_layout()
plt.savefig(f'{OUTPUT_DIR}/stgat_latency.png', dpi=150, bbox_inches='tight')
plt.show()
print('Saved: stgat_latency.png')
"""))

# Cell 20 - Multi-seed instructions
new_cells.append(create_markdown_cell("## 20. Multi-Seed Evaluation\nNote: Running multiple seeds in Colab sequentially takes hours. For multi-seed runs, use the `reproduce.py` script provided in the repository with the `--seeds 42,123,456,789,1024` argument. Below is a code stub if you wish to run it manually."))
new_cells.append(create_code_cell("""# Cell 20 — Multi-Seed Evaluation Stub
# seeds = [42, 123, 456, 789, 1024]
# seed_results = []
# for s in seeds:
#     print(f"Training with seed {s}...")
#     tf.random.set_seed(s)
#     np.random.seed(s)
#     # 1. Re-initialize model
#     # 2. Train model
#     # 3. Evaluate and append to seed_results
# print("Multi-seed evaluation complete.")
"""))

# Append cells to notebook
nb['cells'].extend(new_cells)

with open(notebook_path, 'w', encoding='utf-8') as f:
    json.dump(nb, f, indent=1)

print('Added evaluation, baseline, and ablation cells to main.ipynb successfully.')
