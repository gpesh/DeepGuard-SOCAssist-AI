# DeepGuard evaluation – pre-registered analysis plan

Written BEFORE any model was run on the test set. Its SHA-256 and timestamp are
logged to `prereg.sha256`, and the evaluation script refuses to run if this
file has changed afterwards.

## Data
* /workspace/test_set: 40 ASVspoof 2019 LA **evaluation** clips (10 per
  label × gender cell), all SHA-256 hashes verified against manifest.csv.
* Positive class = **cloned** (spoof). Negative class = genuine (bona fide).

## Models
* AASIST-L (primary) and AASIST (backup), clovaai/aasist commit a04c9863,
  weights hash-pinned in model_manifest.json.
* Same preprocessing as the official evaluation: first 64,600 samples, repeat-padded
  (max_windows = 1). CPU, 4 threads, one clip at a time (batch size 1, like production).

## Decision rule (fixed in advance, NOT tuned on these 40 clips)
* **Flag as cloned if logit_spoof > logit_bonafide** (equivalently,
  spoof_softmax > 0.5). This is the model's own decision boundary. It was
  learned with class weights [0.1 spoof, 0.9 bona fide], which roughly
  offset the 9:1 spoof:genuine ratio in training, so the boundary is
  approximately balanced between the classes.
* No other threshold will be reported as an operating point. Because a
  production threshold should come from the ASVspoof 2019 LA **dev** set
  (or our own calibration data), this rule is a placeholder, not the
  production threshold.

## Threshold-free metrics (reported alongside, cannot be tuned)
* EER and ROC-AUC on the bona fide score (higher = more genuine), pooled and per gender.
  With 10 vs 10 clips per gender, the EER has a resolution of 10 percentage points,
  so these are coarse indicators only.

## Metrics at the pre-registered rule
* Accuracy, FPR (genuine flagged as cloned), FNR (cloned passed as genuine),
  pooled and per gender, with 95% Wilson confidence intervals.
* Per-attack outcome for cloned clips.

## Gender comparison
* Report the male–female difference in FPR, FNR and accuracy.
* With n = 10 per cell, a difference counts as **meaningful** only if it is
  ≥ 2 clips (20 points) **and** a two-sided Fisher exact test gives p < 0.05.
  Smaller differences are reported as "not distinguishable at this sample size".

## Timing
* Model load + warm-up are measured once, separately (startup cost).
* Per clip: validation + load, preprocessing, inference, detector total, measured
  with time.perf_counter inside DeepGuard's detector.
* Report median / p95 / max per model and per gender, against the 30 s target.
* No risk scoring stage exists yet, so "time to classification" here =
  detector total. Upload/transfer time is not included.
