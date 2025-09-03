python3 fit_bench_linear_advanced.py \
  --crit bench.json \
  --params bench-artifacts/applyCmd5V/meta.json  \
  --metric mean \
  --match substring \
  --filter "applyCmd/Pact5Verifier-params/" \
  --unit-scale 1.0 \
  --logy
  --positive-correlations

python3 fit_bench_linear_nonneg.py \
  --crit bench.json \
  --params bench-artifacts/applyCmd5V/meta.json \
  --metric mean \
  --match substring \
  --filter "applyCmd/Pact5Verifier-params/" \
  --unit-scale 1.0 \
  --logy \
  --l2 0.0



python3 nonneg_fit_and_plot.py \
  --crit bench.json \
  --params bench-artifacts/applyCmd5V/meta.json \
  --out-prefix nonneg_fit \
  --metric mean \
  --match substring \
  --filter "applyCmd/Pact5Verifier-params/" \
  --unit-scale 1.0 \
  --logy \
  --l2 0.0 \
  --allow-features bytesHashHexes,bytesStrings,strings,hashHexes