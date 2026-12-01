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
