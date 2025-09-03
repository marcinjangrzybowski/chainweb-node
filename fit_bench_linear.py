#!/usr/bin/env python3
"""
Fit a linear model to Criterion (--json) benchmark results using external
numeric parameters provided in a separate JSON file.

The script is generic w.r.t. number and names of predictor parameters. It will
join rows by matching benchmark names in the Criterion JSON to keys in the
parameters JSON (exact match by default, with flexible options).

USAGE
-----
python fit_bench_linear.py \
  --crit criterion.json \
  --params features.json \
  --out-prefix fit_out \
  --y mean \
  --match substring \
  --unit-scale 1.0 \
  --filter "applyCmd/Pact5Verifier-params/" \
  --logy

- --crit:        One or more Criterion JSON files (pass multiple --crit ...).
- --params:      Path to the JSON map: { "<benchName>": { "<feature>": number, ... }, ... }
- --out-prefix:  Prefix for outputs (CSV + JSON + Markdown summary). Default: fit_results
- --y:           Which summary to use from Criterion entries. Choices: mean | median | min | max.
                (We'll pick the best available among "estimate", "point_estimate", "pointEstimate".)
- --match:       How to match parameter keys to benchmark names:
                   exact      -> identical strings only (fast, strict)
                   suffix     -> parameter key is a suffix of the benchmark name
                   substring  -> parameter key appears anywhere inside benchmark name (default)
                 In suffix/substring modes, we choose the *longest* matching key to break ties.
- --unit-scale:  Multiply raw times by this factor to get seconds. Default 1.0.
                (If your Criterion JSON reports nanoseconds, set --unit-scale 1e-9)
- --filter:      Only include benchmarks whose name contains this substring. Optional.
- --logy:        Fit on log(time) instead of time. Predictions will be exponentiated back.

OUTPUTS
-------
- <prefix>_data.csv:      Merged dataset with features, observed time, prediction, residual.
- <prefix>_coefs.json:    Intercept + coefficients + standard errors + R^2.
- <prefix>_summary.md:    Human-readable summary of the fit.

DEPENDENCIES
------------
- numpy (pip install numpy)
- (optional) pandas for CSV convenience; if not available, we'll write CSV manually.

NOTES
-----
Criterion JSON schemas vary:
- Newer Criterion (e.g., 1.6.x) often uses a top-level list:
  ["criterion","<version>", [ {report...}, ... ] ]
  with per-report fields like "reportName" and "reportAnalysis" (e.g., anMean.estPoint).
- This script supports that form, older "benchmarks" arrays, and a few common variants.
"""

import argparse
import json
import math
import os
import sys
from collections import defaultdict

# Optional pandas for nicer CSV writing
try:
    import pandas as pd  # type: ignore
except Exception:
    pd = None

import numpy as np


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


def load_params(path):
    with open(path, "r", encoding="utf-8") as f:
        params_map = json.load(f)
    # Validate: all values must be dicts of numeric features
    for k, v in params_map.items():
        if not isinstance(v, dict):
            raise ValueError(f"Params for key '{k}' must be an object (got {type(v)}).")
        for f_name, f_val in v.items():
            if not isinstance(f_val, (int, float)):
                raise ValueError(f"Feature '{f_name}' for key '{k}' must be numeric (got {type(f_val)}).")
    return params_map


def _list_of_dicts(x):
    return isinstance(x, list) and x and all(isinstance(el, dict) for el in x)


def _as_benchmark_list(obj):
    """
    Normalize different Criterion JSON shapes to a list of per-benchmark dicts.
    Supports:
      - {"benchmarks":[...]}
      - a list of dicts [...]
      - ["criterion","<version>", [ {...}, {...} ]]  (Criterion 1.6.x)
      - containers where one element is a list of dicts
    """
    # Common dict form
    if isinstance(obj, dict):
        if "benchmarks" in obj and isinstance(obj["benchmarks"], list):
            return obj["benchmarks"]
        for k in ("results", "data"):
            if k in obj and isinstance(obj[k], list):
                return obj[k]
        # Single-entry dict that looks like a report
        if any(k in obj for k in ("name", "mean", "median", "reportName", "reportAnalysis")):
            return [obj]
        raise ValueError("Could not find an array of benchmarks in criterion JSON object.")

    # List forms
    if isinstance(obj, list):
        # Criterion 1.6.x: ["criterion","<version>", [ reports... ]]
        if len(obj) >= 3 and isinstance(obj[0], str) and obj[0].lower() == "criterion" and _list_of_dicts(obj[2]):
            return obj[2]
        # If it's already a list of dicts
        if _list_of_dicts(obj):
            return obj
        # Sometimes the last element is the reports list
        if _list_of_dicts(obj[-1]):
            return obj[-1]
        # Or any element is a list of dicts—pick the first such
        for el in obj:
            if _list_of_dicts(el):
                return el
        raise ValueError("Could not find an array of benchmarks in criterion JSON list.")

    raise ValueError("Unsupported Criterion JSON top-level type.")


def _get_estimate_from_stat(stat_obj):
    # Try common shapes:
    # { "estimate": x } OR { "point_estimate": x } OR { "pointEstimate": x }
    if not isinstance(stat_obj, dict):
        return None
    for key in ("estimate", "point_estimate", "pointEstimate", "estPoint"):
        if key in stat_obj and isinstance(stat_obj[key], (int, float)):
            return float(stat_obj[key])
    # Sometimes nested dicts
    for v in stat_obj.values():
        if isinstance(v, dict):
            val = _get_estimate_from_stat(v)
            if isinstance(val, (int, float)):
                return float(val)
    return None


def _extract_time_from_bench(entry, preferred_stat="mean"):
    """
    Extract a time-like estimate from a single benchmark/report entry.
    Supports both old Criterion "mean/median/min/max" and new "reportAnalysis.anMean.estPoint".
    Returns float seconds or None.
    """
    # 1) Newer Criterion shape: reportAnalysis.anMean.estPoint, etc.
    if "reportAnalysis" in entry and isinstance(entry["reportAnalysis"], dict):
        ra = entry["reportAnalysis"]
        stat_map = {
            "mean": "anMean",
            "median": "anMedian",
            "min": "anMin",
            "max": "anMax",
        }
        order = {
            "mean":   ["anMean", "anMedian", "anMin", "anMax"],
            "median": ["anMedian", "anMean", "anMin", "anMax"],
            "min":    ["anMin", "anMean", "anMedian", "anMax"],
            "max":    ["anMax", "anMean", "anMedian", "anMin"],
        }.get(preferred_stat, ["anMean", "anMedian", "anMin", "anMax"])
        for k in order:
            if k in ra:
                val = _get_estimate_from_stat(ra[k])
                if isinstance(val, (int, float)):
                    return float(val)

        # Fallback: if reportMeasured/reportKeys exist, average the 'time' column
        if "reportKeys" in entry and "reportMeasured" in entry:
            keys = entry["reportKeys"]
            measured = entry["reportMeasured"]
            if isinstance(keys, list) and isinstance(measured, list):
                try:
                    t_idx = keys.index("time")
                    ts = []
                    for row in measured:
                        if isinstance(row, list) and len(row) > t_idx:
                            v = row[t_idx]
                            if isinstance(v, (int, float)):
                                ts.append(float(v))
                    if ts:
                        return float(np.mean(ts))
                except ValueError:
                    pass  # "time" not in keys

    # 2) Older Criterion-like shapes: mean/median/min/max at top-level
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
                return float(val)

    # Sometimes estimates under "estimates": {"mean": {...}, ...}
    if "estimates" in entry and isinstance(entry["estimates"], dict):
        ests = entry["estimates"]
        for stat_name in order:
            if stat_name in ests:
                val = _get_estimate_from_stat(ests[stat_name])
                if isinstance(val, (int, float)):
                    return float(val)

    # Last resorts
    for k in ("time", "estimate"):
        if k in entry and isinstance(entry[k], (int, float)):
            return float(entry[k])

    return None


def load_criterion_times(paths, preferred_stat="mean", unit_scale=1.0, name_filter=None):
    """
    Load one or more Criterion JSON files, produce mapping: name -> list of times (seconds).
    Will average times for duplicate name entries.
    """
    times = defaultdict(list)
    for p in paths:
        with open(p, "r", encoding="utf-8") as f:
            obj = json.load(f)
        benches = _as_benchmark_list(obj)
        for b in benches:
            if not isinstance(b, dict):
                # Robustness: skip non-dicts (e.g., if someone left strings in an array)
                continue

            # Prefer typical name fields; include reportName for new schema
            name = (
                b.get("name")
                or b.get("benchmark")
                or b.get("id")
                or b.get("reportName")
                or None
            )
            if not isinstance(name, str):
                # Construct something stable-ish from simple scalar fields
                cand = b.get("suite") or ""
                if not cand:
                    try:
                        cand = json.dumps(
                            {k: b[k] for k in sorted(b.keys()) if isinstance(b[k], (str, int, float))}
                        )
                    except Exception:
                        cand = "unknown-benchmark"
                name = str(cand)

            if name_filter and name_filter not in name:
                continue

            t = _extract_time_from_bench(b, preferred_stat=preferred_stat)
            if t is None:
                eprint(f"[WARN] Could not extract time for benchmark: {name}")
                continue
            times[name].append(t * unit_scale)

    # average duplicates
    avg_times = {k: float(np.mean(v)) for k, v in times.items() if len(v) > 0}
    return avg_times


def match_key(name, candidates, mode="substring"):
    """
    Match a parameters key to a benchmark name.
    mode = exact | suffix | substring
    Returns the best matching key or None.
    """
    if mode == "exact":
        return name if name in candidates else None

    best = None
    best_len = -1
    if mode == "suffix":
        for k in candidates:
            if name.endswith(k):
                L = len(k)
                if L > best_len:
                    best, best_len = k, L
    elif mode == "substring":
        for k in candidates:
            if k in name:
                L = len(k)
                if L > best_len:
                    best, best_len = k, L
    else:
        raise ValueError(f"Unknown match mode: {mode}")
    return best


def build_dataset(times_map, params_map, match_mode="substring", verbose=True):
    """
    Join times with features.
    Returns:
      rows: list of dicts with keys: ["bench_name", "<features...>", "time_seconds"]
      feature_names: sorted list of feature names present across all rows (union).
    """
    rows = []
    missing = []
    candidates = set(params_map.keys())

    # Determine union of all feature names up-front to allow sparse filling with 0.0
    feature_names = set()
    for v in params_map.values():
        feature_names.update(v.keys())
    feature_names = sorted(feature_names)

    for name, t in sorted(times_map.items()):
        k = match_key(name, candidates, mode=match_mode)
        if k is None:
            missing.append(name)
            continue
        feats = params_map[k]
        row = {"bench_name": name, "time_seconds": float(t)}
        # Fill all features; use 0.0 for any missing in this row
        for fn in feature_names:
            val = feats.get(fn, 0.0)
            row[fn] = float(val)
        rows.append(row)

    if verbose:
        if missing:
            eprint(f"[WARN] No parameters found for {len(missing)} benchmarks (showing up to 10):")
            for m in missing[:10]:
                eprint("   -", m)
        eprint(f"[INFO] Joined rows: {len(rows)}")
        eprint(f"[INFO] Feature columns: {len(feature_names)} -> {feature_names}")

    return rows, feature_names


def fit_linear_model(rows, feature_names, logy=False):
    """
    Ordinary Least Squares via numpy.linalg.lstsq.
    Returns dict with coefficients, standard errors, r2, predictions, etc.
    """
    if not rows:
        raise ValueError("No rows to fit.")

    n = len(rows)
    p = len(feature_names)

    # Design matrix with intercept
    X = np.zeros((n, p + 1), dtype=float)
    y = np.zeros(n, dtype=float)

    for i, r in enumerate(rows):
        X[i, 0] = 1.0  # intercept
        for j, fn in enumerate(feature_names, start=1):
            X[i, j] = float(r.get(fn, 0.0))
        yi = float(r["time_seconds"])
        y[i] = math.log(yi) if logy else yi

    # Solve least squares
    beta, residuals, rank, svals = np.linalg.lstsq(X, y, rcond=None)

    # Predictions
    yhat = X @ beta
    if logy:
        # When fitting log(y), report predictions in original units (seconds)
        yhat_lin = np.exp(yhat)
        y_lin = np.exp(y)  # equals original y
        residuals_lin = y_lin - yhat_lin
        rss_lin = float(np.sum((residuals_lin) ** 2))
        tss_lin = float(np.sum((y_lin - np.mean(y_lin)) ** 2))
        r2 = 1.0 - (rss_lin / tss_lin if tss_lin > 0 else float("nan"))
    else:
        residuals_vec = y - yhat
        rss = float(np.sum(residuals_vec ** 2))
        tss = float(np.sum((y - np.mean(y)) ** 2))
        r2 = 1.0 - (rss / tss if tss > 0 else float("nan"))

    # Standard errors (in the space we fit in)
    dof = max(n - (p + 1), 1)  # avoid zero/negative
    if logy:
        resid_for_se = y - yhat
        rss = float(np.sum(resid_for_se ** 2))
    else:
        rss = float(np.sum((y - yhat) ** 2))

    sigma2 = rss / dof
    XtX = X.T @ X
    try:
        XtX_inv = np.linalg.inv(XtX)
    except np.linalg.LinAlgError:
        # Use pseudo-inverse if singular
        XtX_inv = np.linalg.pinv(XtX)
    var_beta = sigma2 * XtX_inv
    se = np.sqrt(np.diag(var_beta))

    # Build outputs
    coef_map = {"intercept": beta[0]}
    se_map = {"intercept": se[0]}
    for j, fn in enumerate(feature_names, start=1):
        coef_map[fn] = beta[j]
        se_map[fn] = se[j]

    # Attach predictions/residuals in original units
    out_rows = []
    for i, r in enumerate(rows):
        rr = dict(r)  # copy
        if logy:
            rr["pred_seconds"] = float(np.exp(yhat[i]))
            rr["residual_seconds"] = float(r["time_seconds"] - rr["pred_seconds"])
        else:
            rr["pred_seconds"] = float(yhat[i])
            rr["residual_seconds"] = float(r["time_seconds"] - rr["pred_seconds"])
        out_rows.append(rr)

    return {
        "coef": coef_map,
        "se": se_map,
        "r2": r2,
        "rows": out_rows,
        "n": n,
        "p": p,
        "logy": bool(logy),
    }


def write_outputs(result, feature_names, out_prefix):
    # Data CSV
    rows = result["rows"]
    if pd is not None:
        df = pd.DataFrame(rows)
        df.to_csv(f"{out_prefix}_data.csv", index=False)
    else:
        # Minimal CSV writer
        import csv
        fieldnames = list(rows[0].keys())
        with open(f"{out_prefix}_data.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            for r in rows:
                w.writerow(r)

    # Coefs JSON
    coefs_out = {
        "intercept": result["coef"]["intercept"],
        "intercept_se": result["se"]["intercept"],
        "coefficients": {fn: result["coef"][fn] for fn in feature_names},
        "coef_se": {fn: result["se"][fn] for fn in feature_names},
        "r2": result["r2"],
        "n": result["n"],
        "p": result["p"],
        "logy": result["logy"],
    }
    import json as _json
    with open(f"{out_prefix}_coefs.json", "w", encoding="utf-8") as f:
        _json.dump(coefs_out, f, indent=2)

    # Markdown summary
    lines = []
    lines.append(f"# Linear Model Summary\n")
    lines.append(f"- Observations (n): {result['n']}\n- Predictors (p): {result['p']}\n- R²: {result['r2']:.6f}\n- Fitted on log(y): {result['logy']}\n")
    lines.append("## Coefficients (± SE)\n")
    lines.append(f"- intercept = {result['coef']['intercept']:.6g} ± {result['se']['intercept']:.3g}")
    for fn in feature_names:
        lines.append(f"- {fn} = {result['coef'][fn]:.6g} ± {result['se'][fn]:.3g}")
    with open(f"{out_prefix}_summary.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    return f"{out_prefix}_data.csv", f"{out_prefix}_coefs.json", f"{out_prefix}_summary.md"


def main():
    import argparse as _argparse
    ap = _argparse.ArgumentParser(description="Fit linear model to Criterion (--json) results with external numeric features.")
    ap.add_argument("--crit", action="append", required=True, help="Path to a Criterion JSON file. Pass multiple --crit to merge.")
    ap.add_argument("--params", required=True, help="Path to parameters JSON mapping.")
    ap.add_argument("--out-prefix", default="fit_results", help="Output file prefix. Default: fit_results")
    ap.add_argument("--y", choices=["mean", "median", "min", "max"], default="mean", help="Which summary to use from Criterion entries. Default: mean")
    ap.add_argument("--match", choices=["exact", "suffix", "substring"], default="substring", help="How to match parameter keys to benchmark names. Default: substring")
    ap.add_argument("--unit-scale", type=float, default=1.0, help="Multiply raw times by this factor to get seconds. E.g., ns -> s use 1e-9.")
    ap.add_argument("--filter", default=None, help="Only include benchmarks whose name contains this substring.")
    ap.add_argument("--logy", action="store_true", help="Fit on log(time). Predictions are reported in seconds.")
    args = ap.parse_args()

    params_map = load_params(args.params)
    times_map = load_criterion_times(args.crit, preferred_stat=args.y, unit_scale=args.unit_scale, name_filter=args.filter)
    if not times_map:
        eprint("[ERROR] No benchmarks found after filtering / extraction.")
        sys.exit(2)

    rows, feature_names = build_dataset(times_map, params_map, match_mode=args.match, verbose=True)
    if not rows:
        eprint("[ERROR] No rows successfully joined with parameters. Check --match mode, --filter, or param keys.")
        sys.exit(3)

    result = fit_linear_model(rows, feature_names, logy=args.logy)

    data_csv, coefs_json, summary_md = write_outputs(result, feature_names, args.out_prefix)

    print(f"[OK] Wrote: {data_csv}")
    print(f"[OK] Wrote: {coefs_json}")
    print(f"[OK] Wrote: {summary_md}")
    print("\n=== Quick Summary ===")
    print(f"n={result['n']}  p={result['p']}  R^2={result['r2']:.6f}  logy={result['logy']}")
    print("Coefficients:")
    print(f"  intercept = {result['coef']['intercept']:.6g} ± {result['se']['intercept']:.3g}")
    for fn in feature_names:
        print(f"  {fn} = {result['coef'][fn]:.6g} ± {result['se'][fn]:.3g}")


if __name__ == "__main__":
    main()
