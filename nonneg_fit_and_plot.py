import argparse
import json
import math
import os
import sys
import glob
from collections import defaultdict

import numpy as np

# Optional deps
try:
    import pandas as pd  # type: ignore
except Exception:
    pd = None

try:
    import matplotlib.pyplot as plt  # type: ignore
except Exception:
    plt = None


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


# -------------------- Load parameters --------------------

def load_params(path):
    with open(path, "r", encoding="utf-8") as f:
        params_map = json.load(f)
    if not isinstance(params_map, dict):
        raise ValueError("Params JSON must be an object mapping names -> {feature: value, ...}.")
    for k, v in params_map.items():
        if not isinstance(v, dict):
            raise ValueError(f"Params for key '{k}' must be an object.")
        for f_name, f_val in v.items():
            if not isinstance(f_val, (int, float)):
                raise ValueError(f"Feature '{f_name}' for key '{k}' must be numeric (got {type(f_val)}).")
    return params_map


def apply_feature_whitelist(params_map, whitelist):
    if not whitelist:
        return params_map, None
    wl = set(whitelist)
    # Build filtered map
    out = {}
    for k, feats in params_map.items():
        out[k] = {fn: float(v) for fn, v in feats.items() if fn in wl}
    dropped = sorted({fn for feats in params_map.values() for fn in feats.keys()} - wl)
    return out, dropped


# -------------------- Criterion loader (robust) --------------------

def _maybe_report_list(obj):
    if isinstance(obj, list) and len(obj) >= 3 and obj[0] == "criterion" and isinstance(obj[2], list):
        return obj[2]
    return None


def _maybe_benchmarks_array(obj):
    if isinstance(obj, dict) and "benchmarks" in obj and isinstance(obj["benchmarks"], list):
        return obj["benchmarks"]
    return None


def _get_estimate_from_stat(stat_obj):
    if not isinstance(stat_obj, dict):
        return None
    for key in ("estimate", "point_estimate", "pointEstimate", "estPoint"):
        if key in stat_obj and isinstance(stat_obj[key], (int, float)):
            return float(stat_obj[key])
    for v in stat_obj.values():
        if isinstance(v, dict):
            val = _get_estimate_from_stat(v)
            if isinstance(val, (int, float)):
                return float(val)
    return None


def _extract_time_report(entry, metric="mean"):
    name = entry.get("reportName") or entry.get("name") or entry.get("id")
    t = None
    ra = entry.get("reportAnalysis", {})
    if metric == "slope":
        regs = ra.get("anRegress", [])
        if isinstance(regs, list):
            for r in regs:
                if r.get("regResponder") == "time":
                    coeffs = r.get("regCoeffs", {})
                    iters = coeffs.get("iters")
                    t = _get_estimate_from_stat(iters)
                    if isinstance(t, (int, float)):
                        break
    if t is None:
        an_mean = ra.get("anMean")
        t = _get_estimate_from_stat(an_mean)
    return name, (float(t) if isinstance(t, (int, float)) else None)


def _extract_time_legacy(entry, preferred_stat="mean"):
    name = entry.get("name") or entry.get("benchmark") or entry.get("id") or entry.get("reportName")
    order = {
        "mean":   ["mean", "median", "min", "max"],
        "median": ["median", "mean", "min", "max"],
        "min":    ["min", "mean", "median", "max"],
        "max":    ["max", "mean", "median", "min"],
    }.get(preferred_stat, ["mean", "median", "min", "max"])
    for stat_name in order:
        if stat_name in entry:
            val = _get_estimate_from_stat(entry[stat_name])
            if isinstance(val, (int, float)):
                return name, float(val)
    if "estimates" in entry and isinstance(entry["estimates"], dict):
        ests = entry["estimates"]
        for stat_name in order:
            if stat_name in ests:
                val = _get_estimate_from_stat(ests[stat_name])
                if isinstance(val, (int, float)):
                    return name, float(val)
    for k in ("time", "estimate"):
        if k in entry and isinstance(entry[k], (int, float)):
            return name, float(entry[k])
    return name, None


def load_criterion_times(paths, metric="mean", unit_scale=1.0, name_filter=None):
    times = defaultdict(list)
    for p in paths:
        with open(p, "r", encoding="utf-8") as f:
            obj = json.load(f)

        reports = _maybe_report_list(obj)
        if reports is not None:
            for e in reports:
                name, t = _extract_time_report(e, metric=metric)
                if not isinstance(name, str):
                    continue
                if name_filter and name_filter not in name:
                    continue
                if t is None:
                    eprint(f"[WARN] No time for '{name}' in report JSON (metric={metric}).")
                    continue
                times[name].append(t * unit_scale)
            continue

        benches = _maybe_benchmarks_array(obj)
        if benches is not None:
            for e in benches:
                name, t = _extract_time_legacy(e, preferred_stat="mean")
                if not isinstance(name, str):
                    continue
                if name_filter and name_filter not in name:
                    continue
                if t is None:
                    eprint(f"[WARN] No time for '{name}' in legacy JSON.")
                    continue
                times[name].append(t * unit_scale)
            continue

        if isinstance(obj, list):
            for e in obj:
                if isinstance(e, dict):
                    name, t = _extract_time_legacy(e, preferred_stat="mean")
                    if not isinstance(name, str):
                        continue
                    if name_filter and name_filter not in name:
                        continue
                    if t is None:
                        eprint(f"[WARN] No time for '{name}' in list JSON.")
                        continue
                    times[name].append(t * unit_scale)
            continue

        raise ValueError("Unsupported Criterion JSON structure.")

    return {k: float(np.mean(v)) for k, v in times.items() if v}


# -------------------- Join & feature matrix --------------------

def match_key(name, candidates, mode="substring"):
    if mode == "exact":
        return name if name in candidates else None
    best = None
    best_len = -1
    if mode == "suffix":
        for k in candidates:
            if name.endswith(k) and len(k) > best_len:
                best, best_len = k, len(k)
    elif mode == "substring":
        for k in candidates:
            if k in name and len(k) > best_len:
                best, best_len = k, len(k)
    else:
        raise ValueError(f"Unknown match mode: {mode}")
    return best


def build_dataset(times_map, params_map, match_mode="substring", verbose=True):
    rows = []
    missing = []
    candidates = set(params_map.keys())
    feature_names = sorted({fn for v in params_map.values() for fn in v.keys()})
    for name, t in sorted(times_map.items()):
        k = match_key(name, candidates, mode=match_mode)
        if k is None:
            missing.append(name)
            continue
        feats = params_map[k]
        row = {"bench_name": name, "time_seconds": float(t)}
        for fn in feature_names:
            row[fn] = float(feats.get(fn, 0.0))
        rows.append(row)
    if verbose:
        if missing:
            eprint(f"[WARN] No params for {len(missing)} benchmarks (showing up to 10):")
            for m in missing[:10]:
                eprint("   -", m)
        eprint(f"[INFO] Joined rows: {len(rows)}")
        eprint(f"[INFO] Feature columns: {len(feature_names)} -> {feature_names}")
    return rows, feature_names


def standardize(X):
    mu = np.mean(X, axis=0)
    sigma = np.std(X, axis=0, ddof=1)
    zero = sigma == 0
    sigma_safe = sigma.copy()
    sigma_safe[zero] = 1.0
    Xs = (X - mu) / sigma_safe
    return Xs, mu, sigma, zero


# -------------------- Correlations & PSD projection --------------------

def safe_corr_from_std(Xs):
    n = Xs.shape[0]
    if n <= 1:
        return np.eye(Xs.shape[1])
    return (Xs.T @ Xs) / (n - 1)


def nearest_nonneg_correlation(R, max_iter=50, eps=1e-12, tol=1e-9):
    """
    Project to nearest correlation with nonnegative off-diagonals.
    Iteratively:
      1) Symmetrize
      2) Clip off-diagonals to >= 0
      3) PSD projection via eigenvalue clipping
      4) Normalize diagonal to 1
    """
    A = 0.5 * (R + R.T)
    p = A.shape[0]
    for it in range(max_iter):
        # Keep a copy to check convergence
        A_prev = A.copy()

        # (2) Nonnegative off-diagonals
        for i in range(p):
            for j in range(p):
                if i == j:
                    continue
                if A[i, j] < 0:
                    A[i, j] = 0.0

        # (1) Symmetrize
        A = 0.5 * (A + A.T)

        # (3) PSD projection
        w, V = np.linalg.eigh(A)
        w = np.maximum(w, 0.0)
        A = (V * w) @ V.T

        # (4) Normalize diagonal to 1
        d = np.sqrt(np.maximum(np.diag(A), eps))
        Dinv = np.diag(1.0 / d)
        A = Dinv @ A @ Dinv

        # (1) Symmetrize again for good measure
        A = 0.5 * (A + A.T)

        # Check convergence
        diff = np.linalg.norm(A - A_prev, ord='fro')
        if diff <= tol * (1.0 + np.linalg.norm(A_prev, ord='fro')):
            break

    A[A < 0] = 0.0
    np.fill_diagonal(A, 1.0)
    return A


def vif_from_correlation(R):
    try:
        Rinvt = np.linalg.inv(R)
    except np.linalg.LinAlgError:
        Rinvt = np.linalg.pinv(R, rcond=1e-12)
    vifs = np.diag(Rinvt)
    vifs = np.maximum(vifs, 1.0)
    return vifs


# -------------------- Models --------------------

def fit_ols(rows, feature_names, logy=False):
    n = len(rows)
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    used_idx = np.where(~zero)[0].tolist()
    if not used_idx:
        raise ValueError("All features are constant across rows; cannot fit OLS.")
    X = np.ones((n, 1 + len(used_idx)), dtype=float)
    X[:, 1:] = F[:, used_idx]
    y = np.array([float(r["time_seconds"]) for r in rows], dtype=float)
    y_fit = np.log(y) if logy else y

    beta, residuals, rank, svals = np.linalg.lstsq(X, y_fit, rcond=None)
    yhat = X @ beta
    if logy:
        pred = np.exp(yhat)
        obs = y
        rss_lin = float(np.sum((obs - pred) ** 2))
        tss_lin = float(np.sum((obs - np.mean(obs)) ** 2))
        r2 = 1.0 - (rss_lin / tss_lin if tss_lin > 0 else float("nan"))
        resid_for_se = y_fit - yhat
        rss = float(np.sum(resid_for_se ** 2))
    else:
        resid = y_fit - yhat
        rss = float(np.sum(resid ** 2))
        tss = float(np.sum((y_fit - np.mean(y_fit)) ** 2))
        r2 = 1.0 - (rss / tss if tss > 0 else float("nan"))

    dof = max(n - X.shape[1], 1)
    sigma2 = rss / dof
    XtX = X.T @ X
    try:
        XtX_inv = np.linalg.inv(XtX)
    except np.linalg.LinAlgError:
        XtX_inv = np.linalg.pinv(XtX)
    var_beta = sigma2 * XtX_inv
    diag = np.diag(var_beta)
    diag = np.where(diag < 0, 0.0, diag)
    se = np.sqrt(diag)

    coef = {"intercept": float(beta[0])}
    se_map = {"intercept": float(se[0])}
    for j, fn in enumerate(feature_names):
        if j in used_idx:
            pos = used_idx.index(j) + 1
            coef[fn] = float(beta[pos])
            se_map[fn] = float(se[pos])
        else:
            coef[fn] = 0.0
            se_map[fn] = float("nan")

    out_rows = []
    for i, r in enumerate(rows):
        rr = dict(r)
        rr["ols_pred_seconds"] = float(np.exp(yhat[i]) if logy else yhat[i])
        rr["ols_residual_seconds"] = float(r["time_seconds"] - rr["ols_pred_seconds"])
        out_rows.append(rr)

    return {
        "coef": coef,
        "se": se_map,
        "r2": r2,
        "rows": out_rows,
        "used_idx": used_idx,
    }


def fit_nonneg_constrained(rows, feature_names, logy=False, l2=0.0, max_iter=20000, tol=1e-9):
    """
    Minimize 0.5*|| (b0 + X w) - y ||^2 + 0.5*l2*||w||^2  s.t. w >= 0.
    Intercept b0 unconstrained. Projected gradient descent with step 1/(σ_max^2 + l2).
    """
    n = len(rows)
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    used_idx = np.where(~zero)[0].tolist()
    if not used_idx:
        raise ValueError("All features are constant across rows; cannot fit constrained model.")
    X = F[:, used_idx]
    y = np.array([float(r["time_seconds"]) for r in rows], dtype=float)
    y_fit = np.log(y) if logy else y

    # Exact spectral norm (largest singular value)
    svals = np.linalg.svd(X, full_matrices=False, compute_uv=False)
    smax = float(svals[0] if svals.size else 0.0)
    step = 1.0 / max(smax * smax + l2, 1e-12)

    p = X.shape[1]
    w = np.zeros(p, dtype=float)
    prev_obj = float("inf")

    for it in range(max_iter):
        b0 = float(np.mean(y_fit - X @ w))
        r = (b0 + X @ w) - y_fit
        g = X.T @ r + l2 * w
        w_new = np.maximum(0.0, w - step * g)

        b0_new = float(np.mean(y_fit - X @ w_new))
        r_new = (b0_new + X @ w_new) - y_fit
        obj = 0.5 * float(r_new @ r_new) + 0.5 * l2 * float(w_new @ w_new)

        if abs(prev_obj - obj) <= tol * (1.0 + obj):
            w = w_new
            b0 = b0_new
            break
        w = w_new
        prev_obj = obj

    yhat_fit = b0 + X @ w
    pred_seconds = np.exp(yhat_fit) if logy else yhat_fit
    obs_seconds = y
    rss = float(np.sum((obs_seconds - pred_seconds) ** 2))
    tss = float(np.sum((obs_seconds - np.mean(obs_seconds)) ** 2))
    r2 = 1.0 - (rss / tss if tss > 0 else float("nan"))

    coef = {"intercept": float(b0)}
    for j, fn in enumerate(feature_names):
        if j in used_idx:
            pos = used_idx.index(j)
            coef[fn] = float(w[pos])
        else:
            coef[fn] = 0.0

    out_rows = []
    for i, r in enumerate(rows):
        rr = dict(r)
        rr["nn_pred_seconds"] = float(pred_seconds[i])
        rr["nn_residual_seconds"] = float(r["time_seconds"] - rr["nn_pred_seconds"])
        out_rows.append(rr)

    return {
        "coef": coef,
        "rows": out_rows,
        "r2": r2,
        "used_idx": used_idx,
    }


# -------------------- IO helpers --------------------

def write_csv(path, rows, header=None):
    if pd is not None:
        import pandas as _pd
        _pd.DataFrame(rows).to_csv(path, index=False)
        return
    import csv
    if not rows:
        if header:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(header)
        return
    if header is None:
        header = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def write_matrix_csv(path, matrix, row_labels, col_labels):
    if pd is not None:
        df = pd.DataFrame(matrix, index=row_labels, columns=col_labels)
        df.to_csv(path)
    else:
        import csv
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([""] + list(col_labels))
            for i, row in enumerate(matrix):
                w.writerow([row_labels[i]] + list(row))


# -------------------- Plotting --------------------

def read_csv_generic(path):
    if pd is not None:
        return pd.read_csv(path)
    import csv
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        r = csv.DictReader(f)
        for row in r:
            rows.append(row)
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
    return np.array([[float(r.get(c, np.nan)) for c in cols] for r in df_or_rows], dtype=float)


def plot_obs_vs_pred(prefix, data, out_png):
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


def plot_coef_bar(prefix, coef_map, top_k, out_png):
    items = [(k, v) for k, v in coef_map.items() if k != "intercept" and isinstance(v, (int, float)) and v > 0]
    if not items:
        fig = plt.figure()
        plt.title("No positive coefficients to display")
        fig.tight_layout()
        fig.savefig(out_png, dpi=150)
        plt.close(fig)
        return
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


def plot_vif(prefix, feats, vifs, out_png, title):
    order = np.argsort(vifs)[::-1]
    feats = [feats[i] for i in order]
    vifs = vifs[order]
    y = np.arange(len(feats))
    fig = plt.figure()
    plt.barh(y, vifs)
    plt.yticks(y, feats)
    plt.xlabel("VIF")
    plt.title(title)
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_corr_heatmap(prefix, labels, mat, out_png, title):
    mat_disp = np.array(mat)
    mat_disp = np.where(np.isnan(mat_disp), 0.0, mat_disp)
    fig = plt.figure()
    plt.imshow(mat_disp, interpolation="nearest")
    plt.xticks(range(len(labels)), labels, rotation=90)
    plt.yticks(range(len(labels)), labels)
    plt.title(title)
    plt.colorbar()
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def plot_pca_scree(prefix, explained_ratio, out_png):
    if explained_ratio.size == 0:
        fig = plt.figure()
        plt.title("No PCA components (maybe all features constant)")
        fig.tight_layout()
        fig.savefig(out_png, dpi=150)
        plt.close(fig)
        return
    idx = np.arange(1, explained_ratio.size + 1)
    fig = plt.figure()
    plt.plot(idx, explained_ratio, marker="o")
    plt.xlabel("Principal Component")
    plt.ylabel("Explained variance ratio")
    plt.title("PCA Scree (assumed nonnegative correlation)")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


# -------------------- Main --------------------

def main():
    ap = argparse.ArgumentParser(description="Nonnegative-correlation modeling + plots (with feature whitelist).")
    ap.add_argument("--crit", action="append", required=True, help="Path to Criterion JSON (pass multiple --crit ...)")
    ap.add_argument("--params", required=True, help="Path to parameters JSON mapping.")
    ap.add_argument("--out-prefix", default="nonneg_fit", help="Output file prefix. Default: nonneg_fit")
    ap.add_argument("--metric", choices=["mean", "slope"], default="mean", help="Time metric: mean (default) or slope (per-iter).")
    ap.add_argument("--match", choices=["exact", "suffix", "substring"], default="substring", help="How to match param keys to benchmark names. Default: substring")
    ap.add_argument("--unit-scale", type=float, default=1.0, help="Multiply raw times by this factor to get seconds (e.g., ns -> s use 1e-9).")
    ap.add_argument("--filter", default=None, help="Only include benchmarks whose name contains this substring.")
    ap.add_argument("--logy", action="store_true", help="Fit on log(time); predictions reported in seconds.")
    ap.add_argument("--l2", type=float, default=0.0, help="L2 penalty for the nonnegative model (≥ 0).")
    ap.add_argument("--allow-features", default=None, help="Comma-separated whitelist of feature names to include.")
    ap.add_argument("--allow-file", default=None, help="Path to file with newline-separated feature names to include.")
    ap.add_argument("--no-plots", action="store_true", help="Disable plot generation.")
    ap.add_argument("--top-k", type=int, default=15, help="Top-K coefficients to show in coef bar chart. Default: 15")
    args = ap.parse_args()

    # Load params & whitelist
    params_map = load_params(args.params)
    whitelist = set()
    if args.allow_features:
        whitelist.update([s.strip() for s in args.allow_features.split(",") if s.strip()])
    if args.allow_file:
        with open(args.allow_file, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if s:
                    whitelist.add(s)
    params_map, dropped_by_whitelist = apply_feature_whitelist(params_map, whitelist)

    # Criterion times
    times_map = load_criterion_times(args.crit, metric=args.metric, unit_scale=args.unit_scale, name_filter=args.filter)
    if not times_map:
        eprint("[ERROR] No benchmarks found after filtering / extraction.")
        sys.exit(2)

    # Dataset
    rows, feature_names = build_dataset(times_map, params_map, match_mode=args.match, verbose=True)
    if not rows:
        eprint("[ERROR] No rows joined with parameters. Check --match mode, --filter, or param keys.")
        sys.exit(3)

    # Fit models
    ols = fit_ols(rows, feature_names, logy=args.logy)
    nn = fit_nonneg_constrained(rows, feature_names, logy=args.logy, l2=args.l2)

    # Merge predictions
    merged = []
    for i in range(len(rows)):
        m = dict(rows[i])
        m.update({
            "ols_pred_seconds": ols["rows"][i]["ols_pred_seconds"],
            "ols_residual_seconds": ols["rows"][i]["ols_residual_seconds"],
            "nn_pred_seconds": nn["rows"][i]["nn_pred_seconds"],
            "nn_residual_seconds": nn["rows"][i]["nn_residual_seconds"],
        })
        merged.append(m)
    data_csv = f"{args.out_prefix}_data.csv"
    write_csv(data_csv, merged)

    # Save coefficients
    ols_json = f"{args.out_prefix}_ols_coefs.json"
    with open(ols_json, "w", encoding="utf-8") as f:
        json.dump({"r2": ols["r2"], "coefficients": ols["coef"], "se": ols["se"]}, f, indent=2)

    nn_json = f"{args.out_prefix}_nnls_coefs.json"
    with open(nn_json, "w", encoding="utf-8") as f:
        json.dump({"r2": nn["r2"], "coefficients": nn["coef"], "l2": args.l2}, f, indent=2)

    # Diagnostics matrices (empirical & assumed correlations) on non-constant features
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    used_idx = np.where(~zero)[0].tolist()
    used_names = [feature_names[i] for i in used_idx]

    if used_idx:
        Xs_used = Xs[:, used_idx]
        R_emp = safe_corr_from_std(Xs_used)
        R_assumed = nearest_nonneg_correlation(R_emp.copy())
        # VIFs for used features
        vif_emp = vif_from_correlation(R_emp)
        vif_ass = vif_from_correlation(R_assumed)
        # PCA from assumed
        w, V = np.linalg.eigh(R_assumed)
        idx_sort = np.argsort(w)[::-1]
        w = w[idx_sort]
        V = V[:, idx_sort]
        total = np.sum(w) + 1e-30
        expl = w / total
        loadings = V * np.sqrt(np.maximum(w, 0.0))

        # Embed correlations back to full size (NaN where constants involved)
        p = len(feature_names)
        R_emp_full = np.full((p, p), np.nan, dtype=float)
        R_ass_full = np.full((p, p), np.nan, dtype=float)
        for a, ia in enumerate(used_idx):
            for b, ib in enumerate(used_idx):
                R_emp_full[ia, ib] = R_emp[a, b]
                R_ass_full[ia, ib] = R_assumed[a, b]
        for i in range(p):
            if i not in used_idx:
                R_emp_full[i, i] = 1.0
                R_ass_full[i, i] = 1.0
    else:
        R_emp_full = np.eye(len(feature_names))
        R_ass_full = np.eye(len(feature_names))
        used_names = []
        vif_emp = np.array([])
        vif_ass = np.array([])
        w = np.array([])
        expl = np.array([])
        loadings = np.zeros((0, 0))

    # Write diagnostics
    corr_emp_csv = f"{args.out_prefix}_corr_empirical.csv"
    corr_ass_csv = f"{args.out_prefix}_corr_assumed.csv"
    write_matrix_csv(corr_emp_csv, R_emp_full, feature_names, feature_names)
    write_matrix_csv(corr_ass_csv, R_ass_full, feature_names, feature_names)

    vif_emp_csv = f"{args.out_prefix}_vif_empirical.csv"
    vif_ass_csv = f"{args.out_prefix}_vif_assumed.csv"
    write_csv(vif_emp_csv, [{"feature": used_names[i], "VIF_empirical": float(vif_emp[i])} for i in range(len(used_names))], header=["feature", "VIF_empirical"])
    write_csv(vif_ass_csv, [{"feature": used_names[i], "VIF_assumed": float(vif_ass[i])} for i in range(len(used_names))], header=["feature", "VIF_assumed"])

    pca_load_csv = f"{args.out_prefix}_pca_assumed_loadings.csv"
    pca_var_csv = f"{args.out_prefix}_pca_assumed_variance.csv"
    if used_names:
        load_rows = []
        for i, fname in enumerate(used_names):
            row = {"feature": fname}
            for j in range(len(w)):
                row[f"PC{j+1}"] = float(loadings[i, j])
            load_rows.append(row)
        write_csv(pca_load_csv, load_rows)
        var_rows = [{"component": f"PC{j+1}", "eigenvalue": float(w[j]), "explained_ratio": float(expl[j])} for j in range(len(w))]
        write_csv(pca_var_csv, var_rows, header=["component", "eigenvalue", "explained_ratio"])
    else:
        write_csv(pca_load_csv, [], header=["feature"])
        write_csv(pca_var_csv, [], header=["component", "eigenvalue", "explained_ratio"])

    # Summary
    const_feats = [feature_names[i] for i in range(len(feature_names)) if i not in used_idx]
    summary_md = f"{args.out_prefix}_summary.md"
    with open(summary_md, "w", encoding="utf-8") as f:
        f.write("# Nonnegative-Correlation Modeling Summary\n\n")
        f.write(f"- Joined rows: **{len(rows)}**\n")
        f.write(f"- Features provided: **{len(feature_names)}**\n")
        if dropped_by_whitelist:
            f.write(f"- Dropped by whitelist: {', '.join(dropped_by_whitelist)}\n")
        if const_feats:
            f.write(f"- Constant (zero-variance) features (excluded): {', '.join(const_feats)}\n")
        else:
            f.write("- No constant features detected.\n")
        f.write(f"- Fitted on log(y): **{args.logy}**\n")
        f.write(f"- Nonnegative model L2: **{args.l2}**\n\n")
        f.write("## Model Performance\n")
        f.write(f"- Baseline OLS R²: **{ols['r2']:.6f}**\n")
        f.write(f"- Nonnegative-coef R²: **{nn['r2']:.6f}**\n\n")
        f.write("## Files\n")
        for pth in [data_csv, ols_json, nn_json, corr_emp_csv, corr_ass_csv, vif_emp_csv, vif_ass_csv, pca_load_csv, pca_var_csv]:
            f.write(f"- `{pth}`\n")

    # -------------------- PLOTS --------------------
    if not args.no_plots:
        if plt is None:
            eprint("[WARN] matplotlib not available; skipping plots.")
        else:
            data = read_csv_generic(data_csv)
            # 1) Observed vs Predicted (NN model)
            plot_obs_vs_pred(args.out_prefix, data, f"{args.out_prefix}_plot_obs_vs_nn.png")
            # 2) Residual histogram
            plot_residual_hist(args.out_prefix, data, f"{args.out_prefix}_plot_resid_hist.png")
            # 3) Residuals vs fitted
            plot_resid_vs_fitted(args.out_prefix, data, f"{args.out_prefix}_plot_resid_vs_fitted.png")
            # 4) Coefficient bar (top-K)
            with open(nn_json, "r", encoding="utf-8") as f:
                nn_obj = json.load(f)
            plot_coef_bar(args.out_prefix, nn_obj.get("coefficients", {}), args.top_k, f"{args.out_prefix}_plot_coef_bar.png")
            # 5) VIF assumed
            if used_names:
                plot_vif(args.out_prefix, used_names, vif_ass, f"{args.out_prefix}_plot_vif_bar.png", "VIF (assumed nonnegative correlation)")
            # 6) Correlation heatmap assumed
            plot_corr_heatmap(args.out_prefix, feature_names, R_ass_full, f"{args.out_prefix}_plot_corr_heatmap.png", "Assumed Nonnegative Correlation")
            # 7) PCA scree
            plot_pca_scree(args.out_prefix, expl, f"{args.out_prefix}_plot_pca_scree.png")

    print("[OK] Wrote outputs with prefix:", args.out_prefix)


if __name__ == "__main__":
    main()
