# Reproducible aggregate-metric model research

Data: [Numenta Anomaly Benchmark](https://github.com/numenta/NAB/tree/ea702d75cc2258d9d7dd35ca8e5e2539d71f3140), MIT license (included in benchmarks/nab/LICENSE.txt).
Original data paths: data/realAWSCloudwatch/ec2_network_in_257a54.csv and ec2_network_in_5abac7.csv; anomaly intervals subset from labels/combined_windows.json. AWS CloudWatch aggregate network metric values, not packets, users, credentials or attack labels. Data provenance is pinned to the commit above.

Fixed study design: train logistic regression and a six-hidden-unit MLP using
class-balanced SGD; fit normalization on the first entire series only.
Hold out the other complete series; do not tune or choose a production model
on this holdout. Use 20 strictly prior points for causal feature construction.
Compare fixed rule abs(log-relative-median) >= 2. Evaluate fixed threshold .5
with row-level precision, recall, F1, false-positive rate and confusion counts.
This is not official NAB scoring. Anomaly windows are imperfect labels;
two series are insufficient for deployment validation. No attack detection,
attribution, or claims of calibrated probabilities.

Run python research_model.py --output model-results.json. The output contains
actual learned weights, source hashes and measured metrics. CI retains it as
an artifact. No model is shipped for automatic security decisions.

## Source data quality

The first CI run failed on duplicate timestamps in the holdout source. The
original files are unchanged. A pre-feature data-quality rule now collapses
equal timestamps by the median on both series and rejects decreasing
timestamps. The source inspection found 11 redundant timestamp rows in
the held-out file (12 rows sharing one timestamp). No labels or model
scores were used to choose this rule; the initial run produced no metrics.

## Measured reference result (CI run 46731890398)

Training: 4,012 rows. Holdout: 4,699 rows (474 positive-window labels).
| Model | TP | FP | TN | FN | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Fixed rule |137|475|3750|337|0.2523|0.1124|
| Logistic |324|1386|2839|150|0.2967|0.3280|
| MLP |381|2560|1665|93|0.2231|0.6059|

The MLP increases recall but has unacceptable false positives. Neither model
is authorized for operational use. The new ML research tab presents these
fixed reference results with metric selection; CI verifies the counts on
retraining. It does not run inference on user data. Holdout is from the
same external corpus, not an independently collected evaluation cohort.
