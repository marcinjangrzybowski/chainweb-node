# 1) Observed vs Predicted (scatter, y=x guide)

import pandas as pd, matplotlib.pyplot as plt
df = pd.read_csv(f"{__import__('os').environ.get('OUT','adv_fit')}_data.csv")
fig = plt.figure()
plt.scatter(df["pred_seconds"], df["time_seconds"], s=12)
mn = float(min(df["pred_seconds"].min(), df["time_seconds"].min()))
mx = float(max(df["pred_seconds"].max(), df["time_seconds"].max()))
plt.plot([mn,mx],[mn,mx])
plt.xlabel("Predicted (s)")
plt.ylabel("Observed (s)")
plt.title("Observed vs Predicted")
fig.tight_layout(); fig.savefig(f"{__import__('os').environ.get('OUT','adv_fit')}_obs_vs_pred.png", dpi=150)

