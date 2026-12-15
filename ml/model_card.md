# Guardian model card — development status

No new trained model or independent modern scam accuracy result exists in this branch. Contextual rules and limited Android rules are deterministic warning indicators only. Historical SMS spam benchmark is a proxy, not a scam classifier benchmark. The 13 audit cases are development regression examples, not independent evidence.

Baseline training and score evaluation scripts are available. Intended inputs: licensed, consented/de-identified texts with pseudonymous campaign labels and dates. Outputs: aggregate metrics, no deployed model. Train/test campaign overlap and exact normalized duplicates are rejected. Near-duplicate detection, calibration, independent custody and drift testing remain open.

Do not use a lack of flags to infer safety. No message should be silently uploaded; the current previews run locally. No recall, FPR or per-language target has been claimed met.