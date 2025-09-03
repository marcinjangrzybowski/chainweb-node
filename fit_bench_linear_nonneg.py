#!/usr/bin/env python3
"""
Fit a benchmark-time model under the assumption that ALL correlation coefficients
between features are non-negative.

What this script does:
- Loads Criterion (--json) results (supports 1.6.x "report" format and older variants).
- Joins with external numeric features (JSON mapping name -> {feature: value,...}).
- Detects constant (zero-variance) features and excludes them from modeling/diagnostics.
- Computes the empirical correlation matrix (for reference).
- Builds an "assumed" correlation matrix where all off-diagonal entries are >= 0 and the
  matrix is a valid correlation matrix (nearest PSD projection with nonnegativity).
- Computes PCA and VIF using the **assumed** correlation matrix.
- Fits two models:
  (1) Baseline OLS (for comparison, on non-constant features).
  (2) **Constrained** regression with **non-negative coefficients** (intercept free),
      via projected gradient descent (optionally with L2 regularization).
      This enforces monotone, non-decreasing dependence on every feature (given features ≥ 0).

Outputs:
- *_data.csv: merged dataset with predictions/residuals for both models
- *_ols_coefs.json: OLS coefs ± SE, R^2
- *_nnls_coefs.json: Nonnegative-coef model coefs (SEs not provided) + R^2
- *_corr_empirical.csv: empirical correlations (NaN where constant involved)
- *_corr_assumed.csv: assumed nonnegative correlation matrix
- *_vif_empirical.csv, *_vif_assumed.csv: VIFs from empirical vs assumed correlation
- *_pca_assumed_loadings.csv, *_pca_assumed_variance.csv: PCA from assumed correlation
- *_summary.md: readable summary focused on redundancy + the nonnegative-coef model

Usage (examples)
----------------
python3 fit_bench_linear_nonneg.py \
  --crit bench.json \
  --params features.json \
  --out-prefix nonneg_fit \
  --metric mean \
  --match substring \
  --filter "applyCmd/Pact5Verifier-params/" \
  --unit-scale 1.0 \
  --logy \
  --l2 0.0

If your Criterion values are in nanoseconds, set --unit-scale 1e-9.

Notes
-----
- The nonnegative-coef model uses a projected gradient method with a guaranteed
  step size based on the spectral norm (largest singular value) of X.
- Intercept is recomputed to optimal value at each iteration as mean(y - Xw).
- The "assumed nonnegative correlation" is constructed by:
    1) Taking empirical correlation on non-constant standardized features.
    2) Clipping negatives to zero and symmetrizing;
    3) Projecting to PSD via eigenvalue clipping;
    4) Renormalizing diagonal to 1;
    5) Repeating a few iterations to reduce numerical drift and ensure nonnegativity.
"""

import argparse
import json
import math
import os
import sys
from collections import defaultdict

import numpy as np

try:
    import pandas as pd  # type: ignore
except Exception:
    pd = None


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


# -------- Criterion loading (robust) --------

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


# -------- Params & joining --------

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


# -------- Standardization & correlations --------

def standardize(X):
    mu = np.mean(X, axis=0)
    sigma = np.std(X, axis=0, ddof=1)
    zero = sigma == 0
    sigma_safe = sigma.copy()
    sigma_safe[zero] = 1.0
    Xs = (X - mu) / sigma_safe
    return Xs, mu, sigma, zero


def safe_corr_from_std(Xs):
    n = Xs.shape[0]
    if n <= 1:
        return np.eye(Xs.shape[1])
    return (Xs.T @ Xs) / (n - 1)


def nearest_nonneg_correlation(R, max_iter=5, eps=1e-12):
    """
    Project a symmetric matrix to the nearest correlation matrix with
    (a) PSD, (b) unit diagonal, (c) nonnegative off-diagonal.
    Not a full Higham algorithm with constraints, but a practical approximation:
      - clip negatives to 0
      - PSD projection via eigenvalue clipping
      - renormalize diag to 1
      - repeat a few times
    """
    A = 0.5 * (R + R.T)
    p = A.shape[0]
    for it in range(max_iter):
        # 1) Nonnegative off-diagonals
        for i in range(p):
            for j in range(p):
                if i == j:
                    continue
                if A[i, j] < 0:
                    A[i, j] = 0.0
        # 2) Symmetrize
        A = 0.5 * (A + A.T)
        # 3) PSD projection
        w, V = np.linalg.eigh(A)
        w_clipped = np.maximum(w, 0.0)
        A = (V * w_clipped) @ V.T
        # 4) Normalize diagonal to 1
        d = np.sqrt(np.maximum(np.diag(A), eps))
        Dinv = np.diag(1.0 / d)
        A = Dinv @ A @ Dinv
        # 5) Ensure symmetry numerically
        A = 0.5 * (A + A.T)
    # Final safety: clip tiny negatives
    A[A < 0] = 0.0
    np.fill_diagonal(A, 1.0)
    return A


# -------- VIF from correlation --------

def vif_from_correlation(R):
    """
    Compute VIFs from a correlation matrix: VIF_j = (R^{-1})_{jj}.
    Assumes R is positive definite / at least well-conditioned. Uses pinv if needed.
    """
    try:
        Rinvt = np.linalg.inv(R)
    except np.linalg.LinAlgError:
        Rinvt = np.linalg.pinv(R, rcond=1e-12)
    vifs = np.diag(Rinvt)
    # Guard against tiny/negative numeric artifacts
    vifs = np.maximum(vifs, 1.0)
    return vifs


# -------- OLS (baseline) --------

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


# -------- Nonnegative-coefficient regression --------

def spectral_norm_xtx(X):
    # largest eigenvalue of X^T X = (largest singular value of X)^2
    # Use power iteration as a light-weight estimate.
    p = X.shape[1]
    v = np.random.randn(p)
    v /= (np.linalg.norm(v) + 1e-12)
    for _ in range(50):
        v = X.T @ (X @ v)
        nrm = np.linalg.norm(v) + 1e-12
        v = v / nrm
    lam = float(v @ (X.T @ (X @ v)))
    return lam


def fit_nonneg_constrained(rows, feature_names, logy=False, l2=0.0, max_iter=20000, tol=1e-9):
    """
    Minimize 0.5*|| (b0 + X w) - y ||^2 + 0.5*l2*||w||^2 subject to w >= 0.
    Intercept b0 unconstrained and updated to its closed-form optimum each step.
    Uses projected gradient descent with step <= 1 / (lambda_max + l2).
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

    p = X.shape[1]
    w = np.zeros(p, dtype=float)
    # step based on largest eigenvalue of X^T X (estimate)
    lam = spectral_norm_xtx(X)
    step = 1.0 / max(lam + l2, 1e-12)

    prev_obj = float("inf")
    for it in range(max_iter):
        # optimal intercept for current w
        b0 = float(np.mean(y_fit - X @ w))
        r = (b0 + X @ w) - y_fit  # residuals on fit scale

        # gradient wrt w
        g = X.T @ r + l2 * w

        # PGD step
        w_new = w - step * g
        w_new = np.maximum(0.0, w_new)  # projection

        # objective
        b0_new = float(np.mean(y_fit - X @ w_new))
        r_new = (b0_new + X @ w_new) - y_fit
        obj = 0.5 * float(r_new @ r_new) + 0.5 * l2 * float(w_new @ w_new)

        if abs(prev_obj - obj) <= tol * (1.0 + obj):
            w = w_new
            b0 = b0_new
            break
        w = w_new
        prev_obj = obj

    # predictions back to seconds
    yhat_fit = b0 + X @ w
    pred_seconds = np.exp(yhat_fit) if logy else yhat_fit
    obs_seconds = y
    rss = float(np.sum((obs_seconds - pred_seconds) ** 2))
    tss = float(np.sum((obs_seconds - np.mean(obs_seconds)) ** 2))
    r2 = 1.0 - (rss / tss if tss > 0 else float("nan"))

    # Map coefficients back to full feature set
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


# -------- IO helpers --------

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


# -------- Main --------

def main():
    ap = argparse.ArgumentParser(description="Linear modeling under nonnegative correlation & nonnegative coefficients.")
    ap.add_argument("--crit", action="append", required=True, help="Path to Criterion JSON (pass multiple --crit ...)")
    ap.add_argument("--params", required=True, help="Path to parameters JSON mapping.")
    ap.add_argument("--out-prefix", default="nonneg_fit", help="Output file prefix. Default: nonneg_fit")
    ap.add_argument("--metric", choices=["mean", "slope"], default="mean", help="Time metric: mean (default) or slope (per-iter).")
    ap.add_argument("--match", choices=["exact", "suffix", "substring"], default="substring", help="How to match param keys to benchmark names. Default: substring")
    ap.add_argument("--unit-scale", type=float, default=1.0, help="Multiply raw times by this factor to get seconds (e.g., ns -> s use 1e-9).")
    ap.add_argument("--filter", default=None, help="Only include benchmarks whose name contains this substring.")
    ap.add_argument("--logy", action="store_true", help="Fit on log(time); predictions reported in seconds.")
    ap.add_argument("--l2", type=float, default=0.0, help="L2 penalty for the nonnegative model (≥ 0).")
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

    # Baseline OLS (for comparison)
    ols = fit_ols(rows, feature_names, logy=args.logy)

    # Nonnegative-coef model
    nn = fit_nonneg_constrained(rows, feature_names, logy=args.logy, l2=args.l2)

    # Merge predictions for output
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

    # Diagnostics: empirical vs assumed nonneg correlation (on non-constant features)
    F = np.array([[float(r.get(fn, 0.0)) for fn in feature_names] for r in rows], dtype=float)
    Xs, mu, sigma, zero = standardize(F)
    used_idx = np.where(~zero)[0].tolist()
    used_names = [feature_names[i] for i in used_idx]

    if used_idx:
        Xs_used = Xs[:, used_idx]
        R_emp = safe_corr_from_std(Xs_used)
        R_assumed = nearest_nonneg_correlation(R_emp.copy())

        # Embed back into full matrices (NaN where constants involved)
        p = len(feature_names)
        R_emp_full = np.full((p, p), np.nan, dtype=float)
        R_assumed_full = np.full((p, p), np.nan, dtype=float)
        for a, ia in enumerate(used_idx):
            for b, ib in enumerate(used_idx):
                R_emp_full[ia, ib] = R_emp[a, b]
                R_assumed_full[ia, ib] = R_assumed[a, b]
        for i in range(p):
            if i not in used_idx:
                R_emp_full[i, i] = 1.0
                R_assumed_full[i, i] = 1.0
    else:
        R_emp_full = np.eye(len(feature_names))
        R_assumed_full = np.eye(len(feature_names))

    corr_emp_csv = f"{args.out_prefix}_corr_empirical.csv"
    corr_ass_csv = f"{args.out_prefix}_corr_assumed.csv"
    write_matrix_csv(corr_emp_csv, R_emp_full, feature_names, feature_names)
    write_matrix_csv(corr_ass_csv, R_assumed_full, feature_names, feature_names)

    # VIFs
    if used_idx:
        vif_emp = vif_from_correlation(R_emp)  # for used features
        vif_ass = vif_from_correlation(R_assumed)
        vif_emp_rows = [{"feature": used_names[i], "VIF_empirical": float(vif_emp[i])} for i in range(len(used_names))]
        vif_ass_rows = [{"feature": used_names[i], "VIF_assumed": float(vif_ass[i])} for i in range(len(used_names))]
    else:
        vif_emp_rows, vif_ass_rows = [], []

    vif_emp_csv = f"{args.out_prefix}_vif_empirical.csv"
    vif_ass_csv = f"{args.out_prefix}_vif_assumed.csv"
    write_csv(vif_emp_csv, vif_emp_rows, header=["feature", "VIF_empirical"])
    write_csv(vif_ass_csv, vif_ass_rows, header=["feature", "VIF_assumed"])

    # PCA from assumed correlation
    pca_load_csv = f"{args.out_prefix}_pca_assumed_loadings.csv"
    pca_var_csv = f"{args.out_prefix}_pca_assumed_variance.csv"
    if used_idx:
        # eigen-decompose assumed correlation
        w, V = np.linalg.eigh(R_assumed)
        idx_sort = np.argsort(w)[::-1]
        w = w[idx_sort]
        V = V[:, idx_sort]
        total = np.sum(w) + 1e-30
        expl = w / total
        loadings = V * np.sqrt(np.maximum(w, 0.0))

        load_rows = []
        for i, fname in enumerate(used_names):
            row = {"feature": fname}
            for j in range(len(w)):
                row[f"PC{j+1}"] = float(loadings[i, j])
            load_rows.append(row)
        write_csv(pca_load_csv, load_rows)

        var_rows = [{"component": f"PC{j+1}", "eigenvalue": float(w[j]), "explained_ratio": float(expl[j])}
                    for j in range(len(w))]
        write_csv(pca_var_csv, var_rows, header=["component", "eigenvalue", "explained_ratio"])
    else:
        write_csv(pca_load_csv, [], header=["feature"])
        write_csv(pca_var_csv, [], header=["component", "eigenvalue", "explained_ratio"])

    # Summary
    summary_md = f"{args.out_prefix}_summary.md"
    with open(summary_md, "w", encoding="utf-8") as f:
        f.write("# Nonnegative-Correlation Modeling Summary\n\n")
        f.write(f"- Joined rows: **{len(rows)}**\n")
        f.write(f"- Features provided: **{len(feature_names)}**\n")
        const_feats = [feature_names[i] for i in range(len(feature_names)) if i not in used_idx]
        if const_feats:
            f.write(f"- Constant (zero-variance) features (excluded): {', '.join(const_feats)}\n")
        else:
            f.write("- No constant features detected.\n")
        f.write(f"- Fitted on log(y): **{args.logy}**\n")
        f.write(f"- Nonnegative model L2: **{args.l2}**\n\n")

        f.write("## Model Performance\n")
        f.write(f"- Baseline OLS R²: **{ols['r2']:.6f}**\n")
        f.write(f"- Nonnegative-coef R²: **{nn['r2']:.6f}**\n\n")

        f.write("## Notes on the Assumption\n")
        f.write("- We derive an 'assumed' correlation matrix by projecting the empirical correlation\n")
        f.write("  to the nearest PSD matrix with **nonnegative off-diagonals** and unit diagonal.\n")
        f.write("  PCA and VIF reported as *_assumed* use this matrix.\n\n")

        f.write("## Files\n")
        f.write(f"- Data (predictions/residuals): `{data_csv}`\n")
        f.write(f"- OLS coefs: `{ols_json}`\n")
        f.write(f"- Nonnegative-coef coefs: `{nn_json}`\n")
        f.write(f"- Correlation (empirical): `{corr_emp_csv}`\n")
        f.write(f"- Correlation (assumed nonnegative): `{corr_ass_csv}`\n")
        f.write(f"- VIF (empirical): `{vif_emp_csv}`\n")
        f.write(f"- VIF (assumed): `{vif_ass_csv}`\n")
        f.write(f"- PCA from assumed correlation: `{pca_load_csv}`, `{pca_var_csv}`\n")

    print("[OK] Wrote outputs:")
    for pth in [data_csv, ols_json, nn_json, corr_emp_csv, corr_ass_csv, vif_emp_csv, vif_ass_csv, pca_load_csv, pca_var_csv, summary_md]:
        print(" -", pth)


if __name__ == "__main__":
    main()
