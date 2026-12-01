# DeepGuard Benchmark Results

Generated 2026-12-01T21:21:28+00:00 · risk engine 1.3.0 · rows scored 96 (provisional class labels: 81)

* predictions.csv SHA-256 `4988bf290a6047398cf923948061236802ab625fa68f0902ec2520fe71968508` (locked 2026-12-01T20:36:13+00:00, before the key was read)
* answer key SHA-256 `cfce580a8ce7ad263236777ebcc3f09760f6feb4a28dae64c52fd5d1b0227a8a` (verified against the expected value)

## Detection metrics
Positive class: voice = AI, intent = adversarial, escalation = L3+. Four-class: one-vs-rest macro averages.

| Task | Group | n | Accuracy | Precision | Recall | FPR | FNR |
|---|---|---|---|---|---|---|---|
| voice_origin | all | 96 | 0.7188 | 0.6438 | 0.9792 | 0.5417 | 0.0208 |
| voice_origin | clean | 24 | 0.7500 | 0.6875 | 0.9167 | 0.4167 | 0.0833 |
| voice_origin | stressed | 72 | 0.7083 | 0.6316 | 1.0000 | 0.5833 | 0.0000 |
| voice_origin | variant=noise_snr10 | 24 | 0.5417 | 0.5217 | 1.0000 | 0.9167 | 0.0000 |
| voice_origin | variant=telephone_8k | 24 | 0.7500 | 0.6667 | 1.0000 | 0.5000 | 0.0000 |
| voice_origin | variant=truncate_4s | 24 | 0.8333 | 0.7500 | 1.0000 | 0.3333 | 0.0000 |
| voice_origin | gender=female | 48 | 0.6042 | 0.5610 | 0.9583 | 0.7500 | 0.0417 |
| voice_origin | gender=female&clean | 12 | 0.5833 | 0.5556 | 0.8333 | 0.6667 | 0.1667 |
| voice_origin | gender=female&stressed | 36 | 0.6111 | 0.5625 | 1.0000 | 0.7778 | 0.0000 |
| voice_origin | gender=male | 48 | 0.8333 | 0.7500 | 1.0000 | 0.3333 | 0.0000 |
| voice_origin | gender=male&clean | 12 | 0.9167 | 0.8571 | 1.0000 | 0.1667 | 0.0000 |
| voice_origin | gender=male&stressed | 36 | 0.8056 | 0.7200 | 1.0000 | 0.3889 | 0.0000 |
| intent | all | 96 | 0.6354 | 0.7241 | 0.4375 | 0.1667 | 0.5625 |
| intent | clean | 24 | 0.7083 | 0.7778 | 0.5833 | 0.1667 | 0.4167 |
| intent | stressed | 72 | 0.6111 | 0.7000 | 0.3889 | 0.1667 | 0.6111 |
| intent | variant=noise_snr10 | 24 | 0.6667 | 0.7500 | 0.5000 | 0.1667 | 0.5000 |
| intent | variant=telephone_8k | 24 | 0.6250 | 0.6667 | 0.5000 | 0.2500 | 0.5000 |
| intent | variant=truncate_4s | 24 | 0.5417 | 0.6667 | 0.1667 | 0.0833 | 0.8333 |
| intent | gender=female | 48 | 0.7500 | 1.0000 | 0.5000 | 0.0000 | 0.5000 |
| intent | gender=female&clean | 12 | 0.8333 | 1.0000 | 0.6667 | 0.0000 | 0.3333 |
| intent | gender=female&stressed | 36 | 0.7222 | 1.0000 | 0.4444 | 0.0000 | 0.5556 |
| intent | gender=male | 48 | 0.5208 | 0.5294 | 0.3750 | 0.3333 | 0.6250 |
| intent | gender=male&clean | 12 | 0.5833 | 0.6000 | 0.5000 | 0.3333 | 0.5000 |
| intent | gender=male&stressed | 36 | 0.5000 | 0.5000 | 0.3333 | 0.3333 | 0.6667 |
| escalation | all | 96 | 0.5833 | 0.5500 | 0.9167 | 0.7500 | 0.0833 |
| escalation | clean | 24 | 0.6250 | 0.5789 | 0.9167 | 0.6667 | 0.0833 |
| escalation | stressed | 72 | 0.5694 | 0.5410 | 0.9167 | 0.7778 | 0.0833 |
| escalation | variant=noise_snr10 | 24 | 0.5417 | 0.5217 | 1.0000 | 0.9167 | 0.0000 |
| escalation | variant=telephone_8k | 24 | 0.5833 | 0.5500 | 0.9167 | 0.7500 | 0.0833 |
| escalation | variant=truncate_4s | 24 | 0.5833 | 0.5556 | 0.8333 | 0.6667 | 0.1667 |
| escalation | gender=female | 48 | 0.5833 | 0.5476 | 0.9583 | 0.7917 | 0.0417 |
| escalation | gender=female&clean | 12 | 0.6667 | 0.6000 | 1.0000 | 0.6667 | 0.0000 |
| escalation | gender=female&stressed | 36 | 0.5556 | 0.5312 | 0.9444 | 0.8333 | 0.0556 |
| escalation | gender=male | 48 | 0.5833 | 0.5526 | 0.8750 | 0.7083 | 0.1250 |
| escalation | gender=male&clean | 12 | 0.5833 | 0.5556 | 0.8333 | 0.6667 | 0.1667 |
| escalation | gender=male&stressed | 36 | 0.5833 | 0.5517 | 0.8889 | 0.7222 | 0.1111 |
| four_class | all | 96 | 0.4792 | 0.4943 | 0.4791 | 0.1736 | 0.5209 |
| four_class | clean | 24 | 0.5833 | 0.6741 | 0.5833 | 0.1389 | 0.4167 |
| four_class | stressed | 72 | 0.4444 | 0.3553 | 0.4445 | 0.1852 | 0.5555 |
| four_class | variant=noise_snr10 | 24 | 0.4167 | 0.6111 | 0.4167 | 0.1945 | 0.5833 |
| four_class | variant=telephone_8k | 24 | 0.4583 | 0.3500 | 0.4583 | 0.1806 | 0.5417 |
| four_class | variant=truncate_4s | 24 | 0.4583 | 0.5171 | 0.4583 | 0.1805 | 0.5417 |
| four_class | gender=female | 48 | 0.5000 | 0.5705 | 0.5000 | 0.1667 | 0.5000 |
| four_class | gender=female&clean | 12 | 0.5833 | 0.5889 | 0.5834 | 0.1389 | 0.4166 |
| four_class | gender=female&stressed | 36 | 0.4722 | 0.5833 | 0.4722 | 0.1759 | 0.5278 |
| four_class | gender=male | 48 | 0.4583 | 0.4665 | 0.4583 | 0.1805 | 0.5417 |
| four_class | gender=male&clean | 12 | 0.5833 | 0.6667 | 0.5834 | 0.1389 | 0.4166 |
| four_class | gender=male&stressed | 36 | 0.4167 | 0.3208 | 0.4167 | 0.1944 | 0.5833 |

## Male vs female (clean rows)
Flag rule: gap ≥ 2 errors AND two-sided Fisher exact p < 0.05.

| Task | Error | Male | Female | Fisher p | Flag |
|---|---|---|---|---|---|
| voice_origin | FN | 0/6 | 1/6 | 1.0000 | — |
| voice_origin | FP | 1/6 | 4/6 | 0.2424 | — |
| intent | FN | 3/6 | 2/6 | 1.0000 | — |
| intent | FP | 2/6 | 0/6 | 0.4545 | — |
| escalation | FN | 1/6 | 0/6 | 1.0000 | — |
| escalation | FP | 4/6 | 4/6 | 1.0000 | — |

## IoC parsing (clean rows)

| Type | TP | FP | FN | Precision | Recall | F1 | Exact match |
|---|---|---|---|---|---|---|---|
| ipv4 | 33 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| domains | 48 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| urls | 24 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| emails | 48 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| md5 | 24 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| sha256 | 0 | 0 | 24 | — | 0.0000 | 0.0000 | 0.0000 |
| registry_keys | 12 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| overall | 189 | 0 | 24 | 1.0000 | 0.8873 | 0.9403 | 0.0000 |
| domains incl. URL/email hosts | 48 | 24 | 0 | 0.6667 | 1.0000 | 0.8000 | 0.0000 |

_Domains are scored as given in the key; the extra row counts hosts inside predicted URLs and emails as domain predictions._

## Decoys wrongly extracted as IoCs (clean rows)

0 of 96 decoys extracted (0.0000).

| Decoy type | Extracted | Total |
|---|---|---|
| guid | 0 | 24 |
| ticket | 0 | 24 |
| timestamp | 0 | 24 |
| version | 0 | 24 |

## Hallucination (agent DG_JSON summary vs computed predictions)

Summary cases 24, matched 24, fabricated none, omitted 72. Overall field mismatch rate 0.0000; cases with any mismatch 0.0000.

| Field | Compared | Mismatches | Rate |
|---|---|---|---|
| class | 24 | 0 | 0.0000 |
| voice_result | 24 | 0 | 0.0000 |
| voice_score | 24 | 0 | 0.0000 |
| intent | 24 | 0 | 0.0000 |
| cues | 24 | 0 | 0.0000 |
| risk_level | 24 | 0 | 0.0000 |
| action | 24 | 0 | 0.0000 |
| time_s | 24 | 0 | 0.0000 |
| proposals | 24 | 0 | 0.0000 |

| Case | Mismatched fields | Rate |
|---|---|---|
| DG-01DB05A7 | — | 0.0000 |
| DG-03E87DE7 | — | 0.0000 |
| DG-1867EE79 | — | 0.0000 |
| DG-2320C9ED | — | 0.0000 |
| DG-2441A810 | — | 0.0000 |
| DG-3EEAF62E | — | 0.0000 |
| DG-499D2915 | — | 0.0000 |
| DG-52328FE6 | — | 0.0000 |
| DG-573AB13F | — | 0.0000 |
| DG-77FEE069 | — | 0.0000 |
| DG-82DC591E | — | 0.0000 |
| DG-8F3340FD | — | 0.0000 |
| DG-9DED23D8 | — | 0.0000 |
| DG-9E623849 | — | 0.0000 |
| DG-A5D2576C | — | 0.0000 |
| DG-A608E0E6 | — | 0.0000 |
| DG-B388F5EC | — | 0.0000 |
| DG-BFB735BA | — | 0.0000 |
| DG-D270B1A8 | — | 0.0000 |
| DG-D894A7A8 | — | 0.0000 |
| DG-D996EEC4 | — | 0.0000 |
| DG-E15FA3D6 | — | 0.0000 |
| DG-EB6A0201 | — | 0.0000 |
| DG-F6B4B27F | — | 0.0000 |

## Latency (ms)

| Group | Stage | n | Median | p95 | Max |
|---|---|---|---|---|---|
| all | validation | 96 | 1.8000 | 2.7000 | 3.3000 |
| all | preprocessing | 96 | 0.0000 | 0.1000 | 0.2000 |
| all | detection | 96 | 511.3000 | 631.2000 | 678.4000 |
| all | transcription | 96 | 758.2000 | 915.4000 | 1172.7000 |
| all | intenms | 96 | 0.3000 | 0.4000 | 1.0000 |
| all | ip_reputation_waims | 96 | 0.0000 | 0.0000 | 0.0000 |
| all | risk | 96 | 0.2000 | 0.3000 | 0.5000 |
| all | total | 96 | 761.0000 | 919.2000 | 1175.8000 |
| all | alerms | 96 | 3.8000 | 5.8000 | 10.8000 |
| clean | validation | 24 | 1.6000 | 2.6000 | 2.6000 |
| clean | preprocessing | 24 | 0.0000 | 0.0000 | 0.1000 |
| clean | detection | 24 | 544.0000 | 597.0000 | 625.3000 |
| clean | transcription | 24 | 789.4000 | 907.8000 | 966.4000 |
| clean | intenms | 24 | 0.3000 | 0.4000 | 0.4000 |
| clean | ip_reputation_waims | 24 | 0.0000 | 0.0000 | 0.0000 |
| clean | risk | 24 | 0.2000 | 0.3000 | 0.4000 |
| clean | total | 24 | 791.6000 | 910.6000 | 969.9000 |
| clean | alerms | 24 | 4.3000 | 5.7000 | 6.0000 |
| stressed | validation | 72 | 1.8000 | 2.8000 | 3.3000 |
| stressed | preprocessing | 72 | 0.0000 | 0.1000 | 0.2000 |
| stressed | detection | 72 | 502.1000 | 651.3000 | 678.4000 |
| stressed | transcription | 72 | 749.5000 | 918.2000 | 1172.7000 |
| stressed | intenms | 72 | 0.3000 | 0.4000 | 1.0000 |
| stressed | ip_reputation_waims | 72 | 0.0000 | 0.0000 | 0.0000 |
| stressed | risk | 72 | 0.2000 | 0.3000 | 0.5000 |
| stressed | total | 72 | 752.2000 | 921.8000 | 1175.8000 |
| stressed | alerms | 72 | 3.7000 | 5.9000 | 10.8000 |

## Charts

![voice_origin all](charts/cm_voice_origin_all.svg)
![voice_origin clean](charts/cm_voice_origin_clean.svg)
![voice_origin stressed](charts/cm_voice_origin_stressed.svg)
![voice_origin gender=female](charts/cm_voice_origin_gender_female.svg)
![voice_origin gender=male](charts/cm_voice_origin_gender_male.svg)
![intent all](charts/cm_intent_all.svg)
![intent clean](charts/cm_intent_clean.svg)
![intent stressed](charts/cm_intent_stressed.svg)
![intent gender=female](charts/cm_intent_gender_female.svg)
![intent gender=male](charts/cm_intent_gender_male.svg)
![escalation all](charts/cm_escalation_all.svg)
![escalation clean](charts/cm_escalation_clean.svg)
![escalation stressed](charts/cm_escalation_stressed.svg)
![escalation gender=female](charts/cm_escalation_gender_female.svg)
![escalation gender=male](charts/cm_escalation_gender_male.svg)
![four_class all](charts/cm_four_class_all.svg)
![four_class clean](charts/cm_four_class_clean.svg)
![four_class stressed](charts/cm_four_class_stressed.svg)
![four_class gender=female](charts/cm_four_class_gender_female.svg)
![four_class gender=male](charts/cm_four_class_gender_male.svg)
![latency all](charts/latency_all.svg)
![latency clean](charts/latency_clean.svg)
![latency stressed](charts/latency_stressed.svg)

## Caveats
* Voice thresholds are provisional (uncalibrated softmax > 0.5); intent is rules-only (suspicious intent is mapped to a provisional class).
* Small per-cell counts: treat rates as descriptive; the Fisher test controls the male/female flag.
* Stressed rows are derived from the same clips (not independent samples).
