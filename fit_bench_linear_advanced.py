#!/usr/bin/env python3
"""
Advanced analysis for Criterion (--json) benchmarks joined with external numeric parameters.
Fits an OLS model and runs multicollinearity diagnostics (correlations, VIF, condition
number), PCA (via stable SVD), simple BIC-based backward elimination, and a ridge path.

This version is robust to constant (zero-variance) features: it detects and drops them
for diagnostics/modeling (they add no information and can cause NaNs in correlation/PCA).
It reports them in the summary so you can treat them as redundant.
"""

import argparse
import json
import math
import os
import sys
from collections import defaultdict

import numpy as np

# Optional imports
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


# ------------------------- Loading parameters -------------------------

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


# ------------------------- Loading Criterion JSON -------------------------

def _maybe_report_list(obj):
    # Detect Criterion 1.6.x "report" format: ["criterion","<ver>", [ {reportName,...}, ... ] ]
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
    # try nested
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


# ------------------------- Matching to params -------------------------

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


# ------------------------- Utilities -------------------------

def standardize(X):
    mu = np.mean(X, axis=0)
    sigma = np.std(X, axis=0, ddof=1)
    zero = sigma == 0
    sigma_safe = sigma.copy()
    sigma_safe[zero] = 1.0
    Xs = (X - mu) / sigma_safe
    return Xs, mu, sigma, zero


def safe_corr_from_std(Xs):
    # Correlation on already standardized columns with non-constant columns.
    # R = (Xs^T Xs) / (n-1)
    n = Xs.shape[0]
    if n <= 1:
        return np.eye(Xs.shape[1])
    return (Xs.T @ Xs) / (n - 1)


def pca_via_svd(X):
    """
    PCA using SVD on standardized, non-constant columns.
    Returns (R, eigvals, explained_ratio, loadings, used_idx)
    - R is the correlation matrix for used columns.
    - loadings = eigenvectors * sqrt(eigenvalues).
    """
    Xs, mu, sigma, zero = standardize(X)
    used_idx = np.where(~zero)[0].tolist()
    if len(used_idx) == 0:
        return None, None, None, None, used_idx  # no PCA possible

    Xs_used = Xs[:, used_idx]
    n = Xs_used.shape[0]
    # Correlation via SVD
    # SVD of A = Xs / sqrt(n-1). Then R = V diag(s^2) V^T.
    A = Xs_used / math.sqrt(max(n - 1, 1))
    try:
        U, s, Vt = np.linalg.svd(A, full_matrices=False)
    except np.linalg.LinAlgError:
        # As ultimate fallback, use eigh on R constructed from Xs
        R = safe_corr_from_std(Xs_used)
        eigvals, eigvecs = np.linalg.eigh(R)
        idx = np.argsort(eigvals)[::-1]
        eigvals = eigvals[idx]
        eigvecs = eigvecs[:, idx]
        loadings = eigvecs * np.sqrt(np.maximum(eigvals, 0))
        exp_ratio = eigvals / np.sum(np.maximum(eigvals, 0) + 1e-30)
        return R, eigvals, exp_ratio, loadings, used_idx

    eigvals = s ** 2  # already scaled by 1/(n-1)
    # eigenvectors are rows of Vt^T -> columns of V
    V = Vt.T
    R = V @ np.diag(eigvals) @ V.T
    total = np.sum(eigvals) + 1e-30
    exp_ratio = eigvals / total
    loadings = V * np.sqrt(np.maximum(eigvals, 0))
    return R, eigvals, exp_ratio, loadings, used_idx


def compute_vif(F):
    """
    VIF on features (no intercept). Constant columns get VIF = inf.
    Returns array of length p with VIFs (np.inf for constant).
    """
    n, p = F.shape
    vifs = np.full(p, np.inf, dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    idx = np.where(~zero)[0]
    if len(idx) == 0:
        return vifs
    # Work on non-constant subset
    Xs_used = Xs[:, idx]
    for ii, j in enumerate(idx):
        yj = Xs_used[:, [ii]]
        Xj = np.delete(Xs_used, ii, axis=1)
        Xj1 = np.column_stack([np.ones((n, 1)), Xj])
        beta, _, _, _ = np.linalg.lstsq(Xj1, yj, rcond=None)
        yhat = Xj1 @ beta
        resid = yj - yhat
        rss = float(np.sum(resid ** 2))
        tss = float(np.sum((yj - np.mean(yj)) ** 2))
        r2 = 0.0 if tss == 0 else 1.0 - rss / tss
        vifs[j] = 1.0 / max(1e-12, (1.0 - r2))
    return vifs


# ------------------------- OLS fitting -------------------------

def fit_ols(rows, feature_names, logy=False):
    if not rows:
        raise ValueError("No rows to fit.")
    n = len(rows)
    # Build full feature matrix
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    used_idx = np.where(~zero)[0].tolist()
    used_features = [feature_names[i] for i in used_idx]

    # If no variable features, bail
    if not used_idx:
        raise ValueError("All features are constant across rows; cannot fit a model.")

    # Design matrix with intercept + non-constant features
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
    diag = np.where(diag < 0, 0.0, diag)  # clip negatives from numerical noise
    se = np.sqrt(diag)

    coef = {"intercept": float(beta[0])}
    se_map = {"intercept": float(se[0])}

    # Map back to full set: constants get coef 0, se NaN
    for j, fn in enumerate(feature_names):
        if j in used_idx:
            pos = used_idx.index(j) + 1  # +1 for intercept
            coef[fn] = float(beta[pos])
            se_map[fn] = float(se[pos])
        else:
            coef[fn] = 0.0
            se_map[fn] = float("nan")

    out_rows = []
    for i, r in enumerate(rows):
        rr = dict(r)
        if logy:
            rr["pred_seconds"] = float(np.exp(yhat[i]))
        else:
            rr["pred_seconds"] = float(yhat[i])
        rr["residual_seconds"] = float(r["time_seconds"] - rr["pred_seconds"])
        out_rows.append(rr)

    # Condition number and rank on non-constant standardized features
    s = np.linalg.svd(Xs[:, used_idx], compute_uv=False)
    cond = float(s[0] / s[-1]) if s[-1] > 0 else float("inf")
    rankF = int(np.linalg.matrix_rank(Xs[:, used_idx]))

    return {
        "coef": coef,
        "se": se_map,
        "r2": float(r2),
        "rows": out_rows,
        "n": n,
        "p": len(feature_names),
        "rank_features": rankF,
        "cond_features": cond,
        "logy": bool(logy),
        "used_features": used_features,
        "constant_features": [feature_names[i] for i in range(len(feature_names)) if i not in used_idx],
    }


# ------------------------- Model selection and ridge -------------------------

def ridge_path(F, y, alphas):
    # Use non-constant standardized features
    Xs, mu, sigma, zero = standardize(F)
    idx = np.where(~zero)[0].tolist()
    if not idx:
        return idx, np.empty((0, 0))
    Xs_used = Xs[:, idx]
    yc = y - np.mean(y)
    n, p = Xs_used.shape
    XtX = Xs_used.T @ Xs_used
    Xty = Xs_used.T @ yc
    coefs = []
    for a in alphas:
        A = XtX + a * np.eye(p)
        try:
            w = np.linalg.solve(A, Xty)
        except np.linalg.LinAlgError:
            w = np.linalg.lstsq(A, Xty, rcond=None)[0]
        coefs.append(w)
    return idx, np.array(coefs)  # len(alphas) x p


def backward_bic(y, F, feature_names):
    """
    Backward elimination using BIC on non-constant features.
    Returns selected indices (in original feature index space) and metrics.
    """
    Xs, mu, sigma, zero = standardize(F)
    idx = np.where(~zero)[0].tolist()
    if not idx:
        return {
            "selected_indices": [],
            "selected_features": [],
            "bic": float("inf"),
            "r2": float("nan"),
            "k": 1,
            "used_index_map": idx,
        }

    X_full = F[:, idx]
    n = X_full.shape[0]

    def fit_and_bic(cols):
        if not cols:
            return float("inf"), None, None, None
        X = np.column_stack([np.ones((n, 1)), X_full[:, cols]])
        beta, _, _, _ = np.linalg.lstsq(X, y, rcond=None)
        yhat = X @ beta
        rss = float(np.sum((y - yhat) ** 2))
        k = 1 + len(cols)
        bic = n * math.log(rss / n + 1e-30) + k * math.log(n)
        r2 = 1.0 - rss / float(np.sum((y - np.mean(y)) ** 2) + 1e-30)
        return bic, beta, yhat, r2

    remaining = list(range(X_full.shape[1]))
    best_bic, best_beta, best_yhat, best_r2 = fit_and_bic(remaining)

    improved = True
    while improved and len(remaining) > 1:
        improved = False
        best_step = None
        best_candidate_bic = best_bic
        for j in list(remaining):
            cand = [i for i in remaining if i != j]
            bic, beta, yhat, r2 = fit_and_bic(cand)
            if bic < best_candidate_bic - 1e-9:
                improved = True
                best_candidate_bic = bic
                best_step = (cand, bic, beta, yhat, r2)
        if improved and best_step is not None:
            remaining, best_bic, best_beta, best_yhat, best_r2 = best_step

    selected_global = [feature_names[idx[i]] for i in remaining]
    selected_indices_global = [idx[i] for i in remaining]
    return {
        "selected_indices": selected_indices_global,
        "selected_features": selected_global,
        "bic": best_bic,
        "r2": best_r2,
        "k": 1 + len(remaining),
        "used_index_map": idx,
    }


# ------------------------- IO helpers -------------------------

def write_csv(path, rows, header=None):
    if pd is not None:
        import pandas as _pd
        _pd.DataFrame(rows).to_csv(path, index=False)
        return
    import csv
    if not rows:
        # still write header if provided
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


# ------------------------- Main -------------------------

def main():
    ap = argparse.ArgumentParser(description="Advanced linear analysis with redundancy diagnostics for Criterion benchmarks (robust to constant features).")
    ap.add_argument("--crit", action="append", required=True, help="Path to Criterion JSON (pass multiple --crit ...)")
    ap.add_argument("--params", required=True, help="Path to parameters JSON mapping.")
    ap.add_argument("--out-prefix", default="adv_fit", help="Output file prefix. Default: adv_fit")
    ap.add_argument("--metric", choices=["mean", "slope"], default="mean", help="Time metric to extract: mean (default) or slope (per-iter).")
    ap.add_argument("--match", choices=["exact", "suffix", "substring"], default="substring", help="How to match param keys to benchmark names. Default: substring")
    ap.add_argument("--unit-scale", type=float, default=1.0, help="Multiply raw times by this factor to get seconds (e.g., ns -> s use 1e-9).")
    ap.add_argument("--filter", default=None, help="Only include benchmarks whose name contains this substring.")
    ap.add_argument("--logy", action="store_true", help="Fit OLS on log(time); predictions reported in seconds.")
    ap.add_argument("--plots", action="store_true", help="Save correlation heatmap and ridge coefficient path (requires matplotlib).")
    ap.add_argument("--positive-correlations", action="store_true",
                    help="Report correlation coefficients as absolute values (nonnegative). Does not change OLS/PCA.")
    args = ap.parse_args()

    params_map = load_params(args.params)
    times_map = load_criterion_times(args.crit, metric=args.metric, unit_scale=args.unit_scale, name_filter=args.filter)
    if not times_map:
        eprint("[ERROR] No benchmarks found after filtering / extraction.")
        sys.exit(2)

    rows, feature_names = build_dataset(times_map, params_map, match_mode=args.match, verbose=True)
    if not rows:
        eprint("[ERROR] No rows joined with parameters. Check --match mode, --filter, or param keys.")
        sys.exit(3)

    # ---------------- OLS fit (drops constant features internally) ----------------
    ols = fit_ols(rows, feature_names, logy=args.logy)

    # Persist merged data
    data_csv = f"{args.out_prefix}_data.csv"
    write_csv(data_csv, ols["rows"])

    # Prepare feature matrix for diagnostics (all features)
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    y_obs = np.array([float(r["time_seconds"]) for r in rows], dtype=float)
    y_for_model = np.log(y_obs) if args.logy else y_obs

    # Identify constants
    _, _, sigma, zero = standardize(F)
    const_idx = np.where(zero)[0].tolist()
    const_features = [feature_names[i] for i in const_idx]
    used_idx = [i for i in range(len(feature_names)) if i not in const_idx]
    used_features = [feature_names[i] for i in used_idx]

    # Correlation (on non-constant), then embed back to full matrix with NaNs for const pairs
    if used_idx:
        Xs_all, _, _, _ = standardize(F)
        Xs_used = Xs_all[:, used_idx]
        R_used = safe_corr_from_std(Xs_used)
        if args.positive_correlations:
            R_used = np.abs(R_used)
        # Build full R with NaNs for any correlation involving a constant feature
        R_full = np.full((len(feature_names), len(feature_names)), np.nan, dtype=float)
        for a, ia in enumerate(used_idx):
            for b, ib in enumerate(used_idx):
                R_full[ia, ib] = R_used[a, b]
        # Diagonal for constant features is 1.0
        for i in const_idx:
            R_full[i, i] = 1.0
    else:
        # all constant
        R_full = np.eye(len(feature_names), dtype=float)

    corr_csv = f"{args.out_prefix}_corr.csv"
    write_matrix_csv(corr_csv, R_full, feature_names, feature_names)

    # VIF
    vifs_arr = compute_vif(F)
    vif_rows = [{"feature": feature_names[i], "VIF": float(vifs_arr[i])} for i in range(len(feature_names))]
    vif_csv = f"{args.out_prefix}_vif.csv"
    write_csv(vif_csv, vif_rows, header=["feature", "VIF"])

    # PCA via SVD
    R_pca, eigvals, exp_var_ratio, loadings, pca_used_idx = pca_via_svd(F)
    pca_load_csv = f"{args.out_prefix}_pca_loadings.csv"
    pca_var_csv = f"{args.out_prefix}_pca_variance.csv"
    if pca_used_idx:
        load_rows = []
        used_names = [feature_names[i] for i in pca_used_idx]
        for i, fname in enumerate(used_names):
            row = {"feature": fname}
            for j in range(len(eigvals)):
                row[f"PC{j+1}"] = float(loadings[i, j])
            load_rows.append(row)
        write_csv(pca_load_csv, load_rows)

        var_rows = [{"component": f"PC{j+1}", "eigenvalue": float(eigvals[j]), "explained_ratio": float(exp_var_ratio[j])}
                    for j in range(len(eigvals))]
        write_csv(pca_var_csv, var_rows, header=["component", "eigenvalue", "explained_ratio"])
    else:
        # write empty with headers
        write_csv(pca_load_csv, [], header=["feature"])
        write_csv(pca_var_csv, [], header=["component", "eigenvalue", "explained_ratio"])

    # Ridge path
    alphas = np.logspace(-6, 6, num=31)
    ridge_idx, ridge_coefs = ridge_path(F, y_for_model, alphas)
    ridge_csv = f"{args.out_prefix}_ridge_path.csv"
    if len(ridge_idx) and ridge_coefs.size:
        ridge_rows = []
        used_names = [feature_names[i] for i in ridge_idx]
        for ai, a in enumerate(alphas):
            row = {"alpha": float(a)}
            for j, fname in enumerate(used_names):
                row[fname] = float(ridge_coefs[ai, j])
            ridge_rows.append(row)
        write_csv(ridge_csv, ridge_rows, header=["alpha"] + used_names)
    else:
        write_csv(ridge_csv, [], header=["alpha"] + used_features)

    # Backward BIC subset selection (on non-constant features)
    subset = backward_bic(y_for_model, F, feature_names)

    # ---------------- Save OLS Coefs JSON ----------------
    coefs_json = f"{args.out_prefix}_ols_coefs.json"
    with open(coefs_json, "w", encoding="utf-8") as f:
        json.dump({
            "intercept": ols["coef"]["intercept"],
            "intercept_se": ols["se"]["intercept"],
            "coefficients": {fn: ols["coef"][fn] for fn in feature_names},
            "coef_se": {fn: ols["se"][fn] for fn in feature_names},
            "r2": ols["r2"],
            "n": ols["n"],
            "p": ols["p"],
            "rank_features": ols["rank_features"],
            "cond_features": ols["cond_features"],
            "logy": ols["logy"],
            "used_features": ols["used_features"],
            "constant_features": ols["constant_features"],
        }, f, indent=2)

    # ---------------- Subset JSON ----------------
    subset_json = f"{args.out_prefix}_subset_bic.json"
    with open(subset_json, "w", encoding="utf-8") as f:
        json.dump(subset, f, indent=2)

    # ---------------- Plots (optional) ----------------
    if args.plots and plt is not None and used_idx:
        # 1) Correlation heatmap for non-constant subset
        fig1 = plt.figure()
        _Rplot = np.abs(R_pca) if args.positive_correlations else R_pca
        plt.imshow(_Rplot, interpolation="nearest")
        used_names = [feature_names[i] for i in pca_used_idx]
        plt.xticks(range(len(used_names)), used_names, rotation=90)
        plt.yticks(range(len(used_names)), used_names)
        plt.title("Feature correlation (non-constant)")
        plt.colorbar()
        fig1.tight_layout()
        fig1.savefig(f"{args.out_prefix}_corr.png", dpi=150)
        plt.close(fig1)

        # 2) Ridge coefficient paths
        if len(ridge_idx) and ridge_coefs.size:
            fig2 = plt.figure()
            used_names = [feature_names[i] for i in ridge_idx]
            for j, fname in enumerate(used_names):
                plt.plot(alphas, ridge_coefs[:, j], label=fname)
            plt.xscale("log")
            plt.xlabel("alpha")
            plt.ylabel("coef (standardized)")
            plt.title("Ridge coefficient path")
            plt.legend(loc="best", fontsize="small")
            fig2.tight_layout()
            fig2.savefig(f"{args.out_prefix}_ridge_path.png", dpi=150)
            plt.close(fig2)

    # ---------------- Summary Markdown ----------------
    summary_md = f"{args.out_prefix}_summary.md"
    high_corr_pairs = []
    p = len(feature_names)
    # identify high correlations from full R (ignore NaNs)
    for i in range(p):
        for j in range(i + 1, p):
            rij = R_full[i, j]
            if np.isfinite(rij) and abs(rij) >= 0.95:
                high_corr_pairs.append((feature_names[i], feature_names[j], float(rij)))

    # severe VIFs (finite only)
    vifs_finite = []
    for i in range(p):
        val = vifs_arr[i]
        if np.isfinite(val) and val >= 10.0:
            vifs_finite.append((feature_names[i], float(val)))

    with open(summary_md, "w", encoding="utf-8") as f:
        f.write("# Advanced Linear Analysis Summary (robust)\n\n")
        f.write(f"- Observations (n): **{ols['n']}**\n")
        f.write(f"- Predictors provided (p): **{ols['p']}**\n")
        if const_features:
            f.write(f"- Constant (zero-variance) features (dropped from modeling/PCA): {', '.join(const_features)}\n")
        else:
            f.write("- No constant features detected.\n")
        f.write(f"- Feature matrix rank (on non-constant): **{ols['rank_features']}**\n")
        f.write(f"- Feature condition number (std., non-constant): **{ols['cond_features']:.3g}**\n")
        f.write(f"- OLS R²: **{ols['r2']:.6f}**  | Fitted on log(y): **{ols['logy']}**\n\n")

        f.write("## Potential Redundancies\n")
        if high_corr_pairs:
            f.write("- **Highly correlated feature pairs (|r| ≥ 0.95):**\n")
            for a, b, r in high_corr_pairs:
                f.write(f"  - {a} ↔ {b}: r = {r:.4f}\n")
        else:
            f.write("- No feature pairs exceed |r| ≥ 0.95 (among non-constant pairs).\n")

        if vifs_finite:
            f.write("- **High VIFs (≥ 10):**\n")
            for name, val in vifs_finite:
                f.write(f"  - {name}: VIF = {val:.2f}\n")
        else:
            f.write("- No finite VIFs ≥ 10.\n")
        # Note: constant columns have VIF = ∞ by construction; treat them as redundant.

        f.write("\n## PCA (on standardized, non-constant features via SVD)\n")
        if pca_used_idx:
            f.write("- Top explained variance ratios:\n")
            for j in range(min(5, len(exp_var_ratio))):
                f.write(f"  - PC{j+1}: {exp_var_ratio[j]*100:.2f}%\n")
            f.write("- See loadings CSV for co-moving feature groups.\n")
        else:
            f.write("- PCA skipped (all features were constant).\n")

        f.write("\n## BIC Backward Elimination\n")
        f.write(f"- Selected predictors (k={subset['k']-1}): {', '.join(subset['selected_features']) if subset['selected_features'] else '(none)'}\n")
        f.write(f"- Selected-model R² (on fit scale): {subset['r2']:.6f}\n")
        f.write(f"- BIC: {subset['bic']:.3f}\n")

        f.write("\n## Files\n")
        f.write(f"- Data: `{data_csv}`\n")
        f.write(f"- OLS Coefs: `{coefs_json}`\n")
        f.write(f"- Correlations (full, NaN where const-involved): `{corr_csv}`\n")
        f.write(f"- VIF: `{vif_csv}`\n")
        f.write(f"- PCA loadings (non-constant only): `{pca_load_csv}`\n")
        f.write(f"- PCA variance: `{pca_var_csv}`\n")
        f.write(f"- Ridge path: `{ridge_csv}`\n")
        f.write(f"- Subset (BIC): `{subset_json}`\n")

    print("[OK] Wrote outputs:")
    for pth in [data_csv, coefs_json, corr_csv, vif_csv, pca_load_csv, pca_var_csv, ridge_csv, subset_json, summary_md]:
        print(" -", pth)


if __name__ == "__main__":
    main()
