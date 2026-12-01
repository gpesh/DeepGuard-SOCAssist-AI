# Building the dev-set CALIBRATION subset (Windows)

Uses the same `build_test_set.py` (now v2) and the same LA.zip. Standard library
only: nothing to install.

## Why the dev set
Thresholds τ and τ_strong must come from data that is **never** used to report
performance. The dev set has different speakers from the eval set and was
never used in our testing.

## Command

```powershell
cd "$env:USERPROFILE\deepguard"
py build_test_set.py "$env:USERPROFILE\Downloads\LA.zip" --partition dev --out calib_set
```

Defaults: **300 clips per cell → 1,200 clips** (300 genuine male, 300 genuine
female, 300 cloned male, 300 cloned female). Cloned clips are spread evenly over
dev attacks A01–A06 (50 per attack per gender). Expected size is roughly 60–80 MB.

### Why 300 per cell
* τ_strong targets **FPR ≤ 1%**. With 600 genuine clips, 1% = 6 clips, enough
  to place the threshold. With fewer than ~300 genuine clips it becomes guesswork.
* τ targets **FNR ≤ 5%**. With 600 cloned clips, 5% = 30 clips.
* Per-gender checks need each gender to have enough clips on its own.

### If a cell can't be filled
The script prints the clips available per cell **before** selecting, e.g.:

```
clips available (after gender filter):
  male  : 4 speakers | genuine 1,034 | spoofed per attack A01:..., ...
```

If it stops with `Only N genuine male clips available; lower --per-cell`,
rerun with `--per-cell` set to that N (or lower), and in a **new** output folder:

```powershell
py build_test_set.py "$env:USERPROFILE\Downloads\LA.zip" --partition dev --per-cell 250 --out calib_set_250
```

Speakers without a gender entry in the dev ASV protocol files are left out and
listed in `provenance.txt`. Gender is never guessed.

## Check, zip, upload

```powershell
Import-Csv .\calib_set\manifest.csv | Group-Object label, gender | Select-Object Name, Count
Compress-Archive -Path .\calib_set -DestinationPath .\calib_set.zip
Get-FileHash .\calib_set.zip -Algorithm SHA256
```

Send the SHA-256 along with the upload link, so I can confirm I received the same file.
Calibration clips are **labelled on purpose**. This is not a blind test.

## What happens after upload
1. Safe extraction, then every clip hash is checked against `manifest.csv`.
2. `python -m deepguard.calibrate score ...` scores all clips with AASIST-L
   (about 0.25 s per clip, so roughly 5 minutes, run in the background).
3. `python -m deepguard.calibrate fit ...` reports:
   * **τ** (FNR ≤ 5%) and **τ_strong** (FPR ≤ 1%), with bootstrap 95% intervals
   * FPR / FNR at each threshold, pooled and **per gender**, with exact 95% CIs
   * a **gender-safe τ** (FNR ≤ 5% for *each* gender) as an alternative for the team to decide on
4. Thresholds are written to `thresholds.json` (hash-linked to the scores and
   the manifest) and recorded in the audit log. They are then fixed **before** any
   further test runs.

## Caveats to record
* Dev attacks A01–A06 are the **same algorithms AASIST was trained on**, and the
  published checkpoint was selected using dev data. Dev-calibrated thresholds may
  therefore be optimistic for unseen attacks (eval A07–A19, modern voice cloners).
  Re-check the achieved FNR on a larger **eval** subset afterwards, for example:
  `py build_test_set.py LA.zip --partition eval --per-cell 100 --seed 2026 --out eval_check`
* Dev clips are short (about 2–5 s), so this calibrates the single-window
  (`max_windows=1`) setting only. Multi-window scoring of long calls needs its own
  calibration later.

Please delete LA.zip yourself after the upload is confirmed.
