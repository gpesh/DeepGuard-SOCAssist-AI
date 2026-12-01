# DeepGuard – Detector evaluation #1 (ASVspoof 2019 LA eval subset, n = 40)

**Supports:** T0956 (detection performance) · T0750 (correlating results with attack type and gender) · T0723 (documented, reproducible evidence)
**Date:** 2026-11-19 · **Pre-registration:** `PREREGISTRATION.md`, SHA-256 `e16291ca…f8e`, locked 14:22:49Z, before any model run.
**Host:** CPU only, 4 threads, batch size 1 · **Models:** clovaai/aasist @ a04c9863, hash-verified.

## 1. Evidence chain
| Check | Result |
|---|---|
| Download is a real ZIP (not HTML) | ✅ `application/octet-stream`, ZIP magic bytes, 2,453,014 B, SHA-256 `d8d3ae29…ab53` |
| Archive safety | ✅ CRC OK; no traversal paths, symlinks or high-ratio entries; extracted by base name against an allow-list |
| Clip integrity | ✅ 40/40 SHA-256 match manifest.csv (checked again at evaluation time) |
| Provenance | ✅ LA.zip MD5 matched the official value; ODC-By confirmed in the dataset's own LICENSE.txt; gender taken from the eval ASV protocol files |

## 2. Results at the pre-registered rule (flag cloned if logit_spoof > logit_bonafide)

| Model | Group | Accuracy (95% CI) | FPR genuine→cloned | FNR cloned→genuine | EER | ROC-AUC | Median / p95 / max ms |
|---|---|---|---|---|---|---|---|
| **AASIST-L** | Overall | 0.95 (0.84–0.99) | 0/20 (0–0.16) | **2/20** (0.03–0.30) | 0.00 | 1.00 | 210 / 256 / 290 |
| | Male | 0.90 (0.70–0.97) | 0/10 | **2/10** | 0.00 | 1.00 | 216 / 258 / 290 |
| | Female | 1.00 (0.84–1.00) | 0/10 | 0/10 | 0.00 | 1.00 | 207 / 246 / 256 |
| **AASIST** | Overall | 0.95 (0.84–0.99) | 0/20 (0–0.16) | **2/20** (0.03–0.30) | 0.00 | 1.00 | 279 / 325 / 373 |
| | Male | 0.95 (0.76–0.99) | 0/10 | 1/10 | 0.00 | 1.00 | 283 / 313 / 319 |
| | Female | 0.95 (0.76–0.99) | 0/10 | 1/10 | 0.00 | 1.00 | 270 / 334 / 373 |

**Missed cloned clips (false negatives):**
| Clip | Attack | Duration | AASIST-L p(spoof) | AASIST p(spoof) |
|---|---|---|---|---|
| cloned_male_03 | A18 | 3.58 s | 0.105 ✘ | **0.0006** ✘ (confident miss) |
| cloned_male_08 | A10 | 1.41 s | 0.076 ✘ | 0.984 ✔ |
| cloned_female_08 | A07 | 3.63 s | 0.925 ✔ | 0.260 ✘ |

## 3. Main finding: the scores separate the classes, but the default boundary is in the wrong place
* EER = 0 and AUC = 1.0 for both models: every genuine clip scored higher
  than every cloned clip. For AASIST-L, genuine bona fide logits fall in
  [3.98, 8.33] and cloned ones in [−9.85, 1.44].
* Yet the pre-registered two-logit rule still let 2 cloned clips through
  per model. **The model's default boundary is too lenient.** A threshold
  calibrated on separate data would very likely have caught them.
* As pre-registered, **I did not pick a threshold from these 40 clips.**
  Doing so would report 100% accuracy that we could not trust. The
  threshold must be calibrated on the **ASVspoof 2019 LA dev set**, which
  shares no speakers with these eval clips.
* EER resolution here is 10 points per gender and 5 points pooled. EER = 0
  is consistent with the published ~1%, but this sample can't confirm it.

## 4. Male vs female
| Model | FNR male | FNR female | Diff | Fisher p | Meaningful (pre-registered: ≥2 clips and p<0.05)? |
|---|---|---|---|---|---|
| AASIST-L | 2/10 | 0/10 | 2 clips | 0.47 | **No**, not distinguishable at n=10 |
| AASIST | 1/10 | 1/10 | 0 | 1.00 | No |

FPR was 0/10 for both genders and both models. **Watch item:** both AASIST-L
misses were male voices. That isn't evidence of bias at this sample size, but
it is the first thing to re-check on a larger set.

## 5. Time to classification (30 s target)
| | AASIST-L | AASIST |
|---|---|---|
| Startup (load + warm-up, once per worker) | 1,237 ms* | 298 ms |
| Per clip, detector total (median / max) | 210 / 290 ms | 279 / 373 ms |
| … of which validation / preprocessing / inference (median) | 1.4 / 0.1 / 208 ms | 1.4 / 0.1 / 277 ms |

\*Includes first-time library imports in the process. The model load itself was 42 ms.
**Both models use < 1.3% of the 30 s budget.** Inference covers one ~4 s
window. `max_windows = N` costs about N × inference, which is still well
within budget.

## 6. Limitations
1. n = 40: confidence intervals are wide (e.g. FNR 0.03–0.30).
2. 31/40 clips are shorter than the model's 4.04 s window and get
   repeat-padded. All three misses were short clips (1.4–3.6 s). This needs a
   larger sample.
3. All clips are 16 kHz studio-quality speech. Telephone audio (8 kHz,
   codecs, noise) and modern zero-shot voice cloning are **untested**.
4. 19 eval speakers (LA_0049–LA_0068) had no gender entry and were excluded
   by design.
5. The model was trained on ASVspoof 2019 LA train. Eval speakers and most
   attacks are unseen, but the recording conditions match, so expect better
   results than on real calls.

## 7. Recommendations
1. **Calibrate the threshold on the LA dev set** (T0956). Score a balanced
   dev subset, fix the threshold at the dev EER (or at a target FNR, since
   in banking a missed clone costs more than an extra MFA push), then
   re-test on new eval clips.
2. **Never let the detector alone produce Risk Level 1** (T0750). The
   confident A18 miss (p = 0.0006) shows a clone can look clean. A low
   score should allow Level 1 only when the authentication context is also
   low-risk. Privileged or executive requests go to at least Level 2 (MFA).
3. **Consider fusing AASIST-L and AASIST.** They missed different clips
   except A18. Fusion must be designed and calibrated on dev data, not here.
   The cost is about +280 ms, which is affordable.
4. **Primary model: keep AASIST-L.** Same accuracy here, about 25% faster,
   and a wider gap between genuine and cloned scores (2.5 vs 0.8 logits).
5. **Next test set:** ≥ 100 clips per gender, telephone-band versions of the
   same clips, and In-the-Wild (if approved) to test realistic recordings.
