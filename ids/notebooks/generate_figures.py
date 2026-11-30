import os
import json
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix

# Set style for publication quality figures
plt.style.use('seaborn-v0_8-paper')
sns.set_theme(style="whitegrid", context="paper")
plt.rcParams.update({
    'font.size': 12,
    'axes.titlesize': 14,
    'axes.labelsize': 12,
    'xtick.labelsize': 10,
    'ytick.labelsize': 10,
    'legend.fontsize': 10,
    'figure.titlesize': 16,
    'figure.dpi': 300,
    'savefig.dpi': 300,
    'pdf.fonttype': 42,
    'ps.fonttype': 42
})

OUTPUT_DIR = "figures/"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def plot_ablation_study(results_dict):
    """
    Plots a bar chart comparing the full model with ablated versions.
    Expected results_dict format: {"Full ST-GAT": 0.991, "w/o Stream A": 0.85, ...}
    """
    fig, ax = plt.subplots(figsize=(8, 5))
    
    models = list(results_dict.keys())
    f1_scores = list(results_dict.values())
    
    # Define colors - highlight the full model
    colors = ['#4c72b0' if m != 'Full ST-GAT' else '#c44e52' for m in models]
    
    bars = ax.bar(models, f1_scores, color=colors, edgecolor='black', linewidth=1.2)
    
    ax.set_ylim(0.5, 1.0)
    ax.set_ylabel('F1 Score')
    ax.set_title('Ablation Study: Impact of Model Components')
    
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height + 0.01,
                f'{height:.3f}', ha='center', va='bottom', fontsize=10)
    
    plt.xticks(rotation=15, ha='right')
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, 'ablation_study.png'))
    plt.savefig(os.path.join(OUTPUT_DIR, 'ablation_study.pdf'))
    plt.close()
    print("Saved ablation_study.png/pdf")

def plot_baseline_comparison(results_dict):
    """
    Plots a grouped bar chart comparing ST-GAT against baselines.
    """
    fig, ax = plt.subplots(figsize=(10, 6))
    
    models = list(results_dict.keys())
    metrics = list(list(results_dict.values())[0].keys())
    
    x = np.arange(len(models))
    width = 0.2
    
    colors = ['#4c72b0', '#55a868', '#c44e52', '#8172b2']
    
    for i, metric in enumerate(metrics):
        values = [results_dict[m][metric] for m in models]
        bars = ax.bar(x + i*width - width*len(metrics)/2 + width/2, values, width, label=metric, color=colors[i], edgecolor='black')
        
        # Optionally add values on top
        # for bar in bars:
        #     height = bar.get_height()
        #     ax.text(bar.get_x() + bar.get_width()/2., height + 0.005, f'{height:.3f}', ha='center', va='bottom', fontsize=8, rotation=90)
            
    ax.set_ylim(0.7, 1.05)
    ax.set_ylabel('Score')
    ax.set_title('Performance Comparison with Baselines')
    ax.set_xticks(x)
    ax.set_xticklabels(models)
    ax.legend(loc='lower right')
    
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, 'baseline_comparison.png'))
    plt.savefig(os.path.join(OUTPUT_DIR, 'baseline_comparison.pdf'))
    plt.close()
    print("Saved baseline_comparison.png/pdf")

def plot_per_attack_f1(attack_results):
    """
    Horizontal bar chart of F1 scores per attack type.
    """
    fig, ax = plt.subplots(figsize=(10, 8))
    
    # Sort attacks by F1 score
    sorted_attacks = dict(sorted(attack_results.items(), key=lambda item: item[1]))
    
    attacks = list(sorted_attacks.keys())
    f1_scores = list(sorted_attacks.values())
    
    bars = ax.barh(attacks, f1_scores, color='#4c72b0', edgecolor='black')
    
    ax.set_xlim(0.8, 1.02)
    ax.set_xlabel('F1 Score')
    ax.set_title('Per-Attack Type F1 Score (ST-GAT)')
    
    for bar in bars:
        width = bar.get_width()
        ax.text(width + 0.002, bar.get_y() + bar.get_height()/2, f'{width:.4f}', ha='left', va='center', fontsize=10)
        
    plt.tight_layout()
    plt.savefig(os.path.join(OUTPUT_DIR, 'per_attack_f1.png'))
    plt.savefig(os.path.join(OUTPUT_DIR, 'per_attack_f1.pdf'))
    plt.close()
    print("Saved per_attack_f1.png/pdf")

def main():
    print("Generating publication-quality figures...")
    
    # 1. Ablation Study
    # Replace these dummy values with actual results from main.ipynb
    ablation_data = {
        "Full ST-GAT": 0.991,
        "w/o Stream A (Temporal)": 0.942,
        "w/o Stream B (Feature)": 0.978,
        "w/o Stream C (Graph)": 0.931,
        "w/o Stream D (Agg.)": 0.955
    }
    plot_ablation_study(ablation_data)
    
    # 2. Baseline Comparison
    # Replace these dummy values with actual results from main.ipynb
    baseline_data = {
        "Random Forest": {"Accuracy": 0.92, "F1": 0.91, "AUC": 0.93},
        "XGBoost": {"Accuracy": 0.94, "F1": 0.93, "AUC": 0.95},
        "LSTM-only": {"Accuracy": 0.95, "F1": 0.94, "AUC": 0.96},
        "ST-GAT (Ours)": {"Accuracy": 0.984, "F1": 0.991, "AUC": 0.992}
    }
    plot_baseline_comparison(baseline_data)
    
    # 3. Per-attack F1
    # Replace with actual results
    per_attack_data = {
        "timeDelayAttack": 0.9348,
        "dosAttack": 0.9980,
        "trafficCongestionSybil": 0.9995,
        "accelerationMultiplication": 0.9995,
        "dataReplay": 0.9995,
        "feignedBraking": 0.9995,
        "randomSpeedOffset": 0.9995,
        "randomPositionOffset": 0.9995
    }
    plot_per_attack_f1(per_attack_data)
    
    print(f"All figures saved to {OUTPUT_DIR}")

if __name__ == "__main__":
    main()
