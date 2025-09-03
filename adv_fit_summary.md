# Advanced Linear Analysis Summary (robust)

- Observations (n): **216**
- Predictors provided (p): **7**
- Constant (zero-variance) features (dropped from modeling/PCA): bytesDecimals, decimals
- Feature matrix rank (on non-constant): **5**
- Feature condition number (std., non-constant): **16.9**
- OLS R²: **-1.404459**  | Fitted on log(y): **True**

## Potential Redundancies
- No feature pairs exceed |r| ≥ 0.95 (among non-constant pairs).
- **High VIFs (≥ 10):**
  - hashHexes: VIF = 22.28
  - lists: VIF = 48.96
  - strings: VIF = 18.62

## PCA (on standardized, non-constant features via SVD)
- Top explained variance ratios:
  - PC1: 67.51%
  - PC2: 22.40%
  - PC3: 7.22%
  - PC4: 2.63%
  - PC5: 0.24%
- See loadings CSV for co-moving feature groups.

## BIC Backward Elimination
- Selected predictors (k=3): hashHexes, lists, strings
- Selected-model R² (on fit scale): 0.532249
- BIC: 69.773

## Files
- Data: `adv_fit_data.csv`
- OLS Coefs: `adv_fit_ols_coefs.json`
- Correlations (full, NaN where const-involved): `adv_fit_corr.csv`
- VIF: `adv_fit_vif.csv`
- PCA loadings (non-constant only): `adv_fit_pca_loadings.csv`
- PCA variance: `adv_fit_pca_variance.csv`
- Ridge path: `adv_fit_ridge_path.csv`
- Subset (BIC): `adv_fit_subset_bic.json`
