import argparse
import glob
import json
import os
import sys
import math

try:
    import pandas as pd  # type: ignore
except Exception:
    pd = None

import numpy as np
import matplotlib.pyplot as plt  # type: ignore


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


def autodetect_prefix():
    cands = glob.glob("*_nnls_coefs.json")
    if not cands:
        return "nonneg_fit"
    if len(cands) == 1:
        base = os.path.basename(cands[0])
        return base[:-len("_nnls_coefs.json")]
    # pick latest modified
    cands.sort(key=lambda p: os.stat(p).st_mtime, reverse=True)
    base = os.path.basename(cands[0])
    return base[:-len("_nnls_coefs.json")]


def read_csv(path):
    if pd is not None:
        return pd.read_csv(path)
    # minimal CSV reader fallback
    import csv
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        r = csv.DictReader(f)
        for row in r:
            rows.append(row)
    # convert numeric-looking fields
    if rows:
        keys = list(rows[0].keys())
        for row in rows:
            for k in keys:
                try:
                    row[k] = float(row[k])
                except Exception:
                    pass
    return rows


def ensure_array(df_or_rows, cols):
    if pd is not None and hasattr(df_or_rows, "to_dict"):
        df = df_or_rows
        return np.array(df[cols].values, dtype=float)
    # list-of-dicts
    return np.array([[float(r.get(c, np.nan)) for c in cols] for r in df_or_rows], dtype=float)


def plot_obs_vs_pred(prefix, data, out_png):
    # time_seconds vs nn_pred_seconds
    obs = ensure_array(data, ["time_seconds"]).reshape(-1)
    pred = ensure_array(data, ["nn_pred_seconds"]).reshape(-1)
    fig = plt.figure()
    plt.scatter(obs, pred, s=16)
    mn = float(np.nanmin([obs.min(), pred.min()]))
    mx = float(np.nanmax([obs.max(), pred.max()]))
    plt.plot([mn, mx], [mn, mx])
    plt.xlabel("Observed (seconds)")
    plt.ylabel("Predicted (seconds) — nonnegative model")
    plt.title("Observed vs Predicted")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_residual_hist(prefix, data, out_png):
    resid = ensure_array(data, ["nn_residual_seconds"]).reshape(-1)
    fig = plt.figure()
    plt.hist(resid, bins=30)
    plt.xlabel("Residual (seconds)")
    plt.ylabel("Count")
    plt.title("Residuals (nonnegative model)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_resid_vs_fitted(prefix, data, out_png):
    pred = ensure_array(data, ["nn_pred_seconds"]).reshape(-1)
    resid = ensure_array(data, ["nn_residual_seconds"]).reshape(-1)
    fig = plt.figure()
    plt.scatter(pred, resid, s=12)
    plt.axhline(0.0)
    plt.xlabel("Fitted values (seconds)")
    plt.ylabel("Residual (seconds)")
    plt.title("Residuals vs Fitted (nonnegative model)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_coef_bar(prefix, nn_json_path, top_k, out_png):
    with open(nn_json_path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    coef = obj.get("coefficients", {})
    # drop intercept; keep positive only
    items = [(k, v) for k, v in coef.items() if k != "intercept" and isinstance(v, (int, float)) and v > 0]
    if not items:
        # still write an empty chart with notice
        fig = plt.figure()
        plt.title("No positive coefficients to display")
        fig.tight_layout()
        fig.savefig(out_png, dpi=150)
        plt.close(fig)
        return
    # sort by value descending, take top_k
    items.sort(key=lambda kv: kv[1], reverse=True)
    items = items[:top_k]
    labels = [k for k, _ in items]
    values = [v for _, v in items]
    y = np.arange(len(labels))
    fig = plt.figure()
    plt.barh(y, values)
    plt.yticks(y, labels)
    plt.xlabel("Coefficient (>= 0)")
    plt.title(f"Top {len(labels)} Nonnegative Coefficients")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_vif(prefix, vif_assumed_csv, out_png):
    data = read_csv(vif_assumed_csv)
    if pd is not None and hasattr(data, "to_dict"):
        df = data
        feats = list(df["feature"].astype(str).values)
        vifs = np.array(df["VIF_assumed"].values, dtype=float)
    else:
        feats = [str(r.get("feature", "")) for r in data]
        vifs = np.array([float(r.get("VIF_assumed", np.nan)) for r in data], dtype=float)
    order = np.argsort(vifs)[::-1]
    feats = [feats[i] for i in order]
    vifs = vifs[order]
    y = np.arange(len(feats))
    fig = plt.figure()
    plt.barh(y, vifs)
    plt.yticks(y, feats)
    plt.xlabel("VIF (assumed R)")
    plt.title("Variance Inflation Factors (assumed nonnegative correlation)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_corr_heatmap(prefix, corr_assumed_csv, out_png):
    # Read as matrix
    if pd is not None:
        df = pd.read_csv(corr_assumed_csv, index_col=0)
        mat = df.values.astype(float)
        labels = list(df.columns)
    else:
        import csv
        rows = []
        with open(corr_assumed_csv, "r", encoding="utf-8") as f:
            r = csv.reader(f)
            rows = list(r)
        labels = rows[0][1:]
        mat = np.array([[float(x) if x not in ("", "nan", "NaN") else np.nan for x in row[1:]] for row in rows[1:]], dtype=float)
    # Replace NaNs with 0 just for display
    mat_disp = np.array(mat)
    mat_disp = np.where(np.isnan(mat_disp), 0.0, mat_disp)
    fig = plt.figure()
    plt.imshow(mat_disp, interpolation="nearest")
    plt.xticks(range(len(labels)), labels, rotation=90)
    plt.yticks(range(len(labels)), labels)
    plt.title("Assumed Nonnegative Correlation")
    plt.colorbar()
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_pca_scree(prefix, pca_var_csv, out_png):
    data = read_csv(pca_var_csv)
    if pd is not None and hasattr(data, "to_dict"):
        df = data
        expl = np.array(df["explained_ratio"].values, dtype=float)
    else:
        expl = np.array([float(r.get("explained_ratio", np.nan)) for r in data], dtype=float)
    if expl.size == 0:
        fig = plt.figure()
        plt.title("No PCA components found (maybe all features constant)")
        fig.tight_layout()
        fig.savefig(out_png, dpi=150)
        plt.close(fig)
        return
    idx = np.arange(1, expl.size + 1)
    fig = plt.figure()
    plt.plot(idx, expl, marker="o")
    plt.xlabel("Principal Component")
    plt.ylabel("Explained variance ratio")
    plt.title("PCA Scree (assumed nonnegative correlation)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser(description="Make informative plots for nonnegative-correlation analysis results.")
    ap.add_argument("--prefix", default=None, help="Prefix of result files (default: autodetect or 'nonneg_fit').")
    ap.add_argument("--top-k", type=int, default=15, help="Top-K coefficients to show in coef bar chart. Default: 15")
    args = ap.parse_args()

    prefix = args.prefix or autodetect_prefix()
    # Paths
    data_csv = f"{prefix}_data.csv"
    nn_json = f"{prefix}_nnls_coefs.json"
    corr_ass_csv = f"{prefix}_corr_assumed.csv"
    vif_ass_csv = f"{prefix}_vif_assumed.csv"
    pca_var_csv = f"{prefix}_pca_assumed_variance.csv"

    # Check files
    needed = [data_csv, nn_json, corr_ass_csv, vif_ass_csv, pca_var_csv]
    missing = [p for p in needed if not os.path.exists(p)]
    if missing:
        eprint("[ERROR] Missing inputs:", ", ".join(missing))
        eprint("Hint: run fit_bench_linear_nonneg.py first or pass --prefix to match your outputs.")
        sys.exit(2)

    # Load primary data
    data = read_csv(data_csv)

    # 1) Observed vs predicted (nonneg model)
    plot_obs_vs_pred(prefix, data, f"{prefix}_plot_obs_vs_nn.png")

    # 2) Residual histogram
    plot_residual_hist(prefix, data, f"{prefix}_plot_resid_hist.png")

    # 3) Residuals vs fitted
    plot_resid_vs_fitted(prefix, data, f"{prefix}_plot_resid_vs_fitted.png")

    # 4) Coefficient bar (top-K)
    plot_coef_bar(prefix, nn_json, args.top_k, f"{prefix}_plot_coef_bar.png")

    # 5) VIF (assumed R)
    plot_vif(prefix, vif_ass_csv, f"{prefix}_plot_vif_bar.png")

    # 6) Correlation heatmap (assumed R)
    plot_corr_heatmap(prefix, corr_ass_csv, f"{prefix}_plot_corr_heatmap.png")

    # 7) PCA scree (assumed R)
    plot_pca_scree(prefix, pca_var_csv, f"{prefix}_plot_pca_scree.png")

    print("[OK] Wrote plot PNGs with prefix:", prefix)


if __name__ == "__main__":
    main()

