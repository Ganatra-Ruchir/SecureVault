# CPU aggregate research v2 — predeclared design

Separate from the original network-volume reference. Data from Numenta NAB,
pinned commit ea702d75cc2258d9d7dd35ca8e5e2539d71f3140; MIT notice included. Seven CPU utilization series,
three train, one validation, three untouched test (one all-negative).
Original bytes are retained. Same corpus, not independent collection.
No security incident labels. Model is regularized logistic regression with
seven causal features (40 prior points); unweighted loss and threshold
selection use training and validation only. Choose maximal validation
recall with false-positive rate <=5%, break ties by lower FPR and higher
threshold. Always-negative is permitted rather than relaxing the budget.
Test FPR is not guaranteed. Compare predeclared absolute log change from
prior median >=0.5 baseline. Report pooled and per-series confusion counts;
do not compare scores across CPU and network tasks as an improvement.
Run python research_v2.py --output cpu-model-results.json. No runtime
security scoring or deployment approval.

## Measured result: run 46735285378

11,976 train, 3,992 validation, 11,976 holdout rows. Selected threshold .84,
validation FPR 4.60%, validation recall 12.41%. Test confusion counts:

| Model | TP | FP | TN | FN | F1 |
|---|---:|---:|---:|---:|---:|
| Fixed rule |44|77|11153|702|.1015|
| Trained logistic |16|22|11208|730|.0408|

Test false-positive rate .196% vs baseline .686%; recall 2.14% vs 5.90%.
The trained model misses almost all labeled anomalies and is rejected for
operational use. No test-set retuning or superiority claim. Further model
selection requires a fresh holdout and broader independent sources.
