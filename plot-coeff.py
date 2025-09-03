import json, numpy as np, matplotlib.pyplot as plt
out = __import__('os').environ.get('OUT','adv_fit')
with open(f"{out}_ols_coefs.json","r",encoding="utf-8") as f:
    j = json.load(f)
coef = j["coefficients"]; se = j["coef_se"]
names = [k for k in coef.keys() if k != "intercept"]
# sort by absolute magnitude
names.sort(key=lambda k: abs(coef[k]), reverse=True)
vals = np.array([coef[k] for k in names], float)
err  = np.array([se[k]   for k in names], float)
fig = plt.figure()
x = range(len(names))
plt.bar(x, vals, yerr=err, capsize=3)
plt.xticks(list(x), names, rotation=60, ha="right")
plt.ylabel("Coefficient"); plt.title("OLS Coefficients (± SE)")
fig.tight_layout(); fig.savefig(f"{out}_coefs_bar.png", dpi=150)
