#!/usr/bin/env python3
"""
DeepGuard - ASVspoof 2019 LA balanced subset builder  (v2: eval + dev)
=====================================================================

Builds a gender-balanced subset from the official ASVspoof 2019 LA.zip
WITHOUT extracting the full archive.

  --partition eval  (default)  10 per cell  -> blind-style TEST set
  --partition dev               300 per cell -> threshold CALIBRATION set

  cells: genuine-male | genuine-female | cloned-male | cloned-female
  Spoofed clips are spread evenly across the partition's attack types
  (eval: A07-A19, dev: A01-A06) and across speakers.

Uses ONLY the Python standard library (Python 3.8+). Nothing to pip install.

Steps (any failure stops the script; partial output is rolled back):
  1. Verify LA.zip MD5 against the value published by Edinburgh DataShare.
  2. Print the dataset licence; confirm it is ODC-By.
  3. Parse the partition's CM protocol (labels + attack types).
  4. Take speaker gender ONLY from the partition's ASV enrolment lists
     (ASVspoof2019.LA.asv.<partition>.{female,male}.trn.txt). Never guessed.
  5. Report clips available per cell, then select deterministically (seed).
  6. Copy the selected FLAC clips out of the zip under new names.
  7. Write manifest.csv and provenance.txt.
  8. Remind you to delete LA.zip yourself (it is NOT deleted automatically).

DCWF: T0956 (labelled detection data), T0723 (provenance / audit trail).

Usage:
  python build_test_set.py PATH\\TO\\LA.zip                                  # eval test set
  python build_test_set.py PATH\\TO\\LA.zip --partition dev --out calib_set  # dev calibration set
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import hashlib
import random
import re
import sys
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------
OFFICIAL_LA_ZIP_MD5 = "30c98f11d8b2bc21f2c257bfd78bb5c5"
OFFICIAL_LA_ZIP_SIZE = 7_640_952_520

PARTITIONS = {
    "eval": {"cm": "ASVspoof2019.LA.cm.eval.trl.txt", "utt": r"^LA_E_[0-9]{7}$",
             "folder": "_eval/", "default_per_cell": 10, "default_out": "test_set",
             "prefix": ""},
    "dev": {"cm": "ASVspoof2019.LA.cm.dev.trl.txt", "utt": r"^LA_D_[0-9]{7}$",
            "folder": "_dev/", "default_per_cell": 300, "default_out": "calib_set",
            "prefix": "dev_"},
}
LICENCE_NAME_RE = re.compile(r"licen[cs]e", re.IGNORECASE)
ODC_BY_MARKERS = ("open data commons attribution", "odc-by",
                  "opendatacommons.org/licenses/by")

MAX_PER_CELL = 2000
MAX_CLIP_BYTES = 20 * 1024 * 1024   # zip-bomb guard: real clips are < 1 MB
MAX_PROTOCOL_BYTES = 50 * 1024 * 1024
ID_RE = re.compile(r"^LA_[0-9]{4}$")
ATTACK_RE = re.compile(r"^(A[0-9]{2}|-)$")


class BuildError(Exception):
    """Fatal, user-facing error. The script stops; nothing is half-trusted."""


def gender_file_re(partition: str) -> re.Pattern:
    return re.compile(rf"ASVspoof2019\.LA\.asv\.{partition}\.(female|male)\.trn\.txt$",
                      re.IGNORECASE)


# --------------------------------------------------------------------------
# Step 1 - integrity
# --------------------------------------------------------------------------
def verify_md5(zip_path: Path, expected: str) -> str:
    size = zip_path.stat().st_size
    if size != OFFICIAL_LA_ZIP_SIZE and expected == OFFICIAL_LA_ZIP_MD5:
        print(f"  WARNING: size is {size:,} bytes, official size is "
              f"{OFFICIAL_LA_ZIP_SIZE:,}. Download may be incomplete.")
    md5 = hashlib.md5()
    done, step, next_report = 0, 1024 * 1024 * 8, 0
    with zip_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(step), b""):
            md5.update(chunk)
            done += len(chunk)
            pct = int(done * 100 / size) if size else 100
            if pct >= next_report:
                print(f"\r  hashing... {pct:3d}%", end="", flush=True)
                next_report = pct + 5
    print()
    actual = md5.hexdigest()
    if actual.lower() != expected.lower():
        raise BuildError(
            f"MD5 MISMATCH\n  expected: {expected}\n  actual:   {actual}\n"
            "The archive is corrupt, incomplete, or not the official file. "
            "Re-download it from Edinburgh DataShare. Nothing was extracted.")
    return actual


# --------------------------------------------------------------------------
# Safe zip helpers
# --------------------------------------------------------------------------
def find_members(zf: zipfile.ZipFile, predicate) -> list:
    return [i for i in zf.infolist()
            if not i.is_dir() and predicate(PurePosixPath(i.filename).name)]


def read_text_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> str:
    if info.file_size > MAX_PROTOCOL_BYTES:
        raise BuildError(f"{info.filename} is unexpectedly large "
                         f"({info.file_size:,} bytes) - refusing to read.")
    return zf.read(info).decode("utf-8", errors="replace")


def single_member(zf, basename: str) -> zipfile.ZipInfo:
    hits = find_members(zf, lambda n: n == basename)
    if len(hits) != 1:
        raise BuildError(f"Expected exactly one '{basename}' in the zip, "
                         f"found {len(hits)}: {[h.filename for h in hits]}")
    return hits[0]


# --------------------------------------------------------------------------
# Step 2 - licence
# --------------------------------------------------------------------------
def check_licence(zf: zipfile.ZipFile, accept_override: bool) -> str:
    lic_members = find_members(zf, lambda n: bool(LICENCE_NAME_RE.search(n)))
    readme_members = find_members(
        zf, lambda n: n.upper().startswith("README") and n.lower().endswith(".txt"))

    if not lic_members:
        print("  No file with 'license'/'licence' in its name was found in the zip.")
    printed = set()
    for info in lic_members:
        text = read_text_member(zf, info)
        digest = hashlib.sha256(text.encode()).hexdigest()
        if digest in printed:               # identical copies: print once
            print(f"  (identical licence text also in {info.filename})")
            continue
        printed.add(digest)
        print(f"\n----- BEGIN {info.filename} -----")
        print(text.rstrip())
        print(f"----- END {info.filename} -----\n")

    evidence = [i.filename for i in lic_members + readme_members
                if any(m in read_text_member(zf, i).lower() for m in ODC_BY_MARKERS)]
    if evidence:
        result = "ODC-By CONFIRMED in: " + ", ".join(evidence)
        print("  " + result)
        return result
    if accept_override:
        result = ("ODC-By NOT detected automatically; user passed "
                  "--licence-reviewed after manual review")
        print("  WARNING: " + result)
        return result
    raise BuildError(
        "Could not confirm the ODC-By licence from files inside the zip. "
        "Review the licence on the DataShare page. If it is ODC-By, re-run "
        "with --licence-reviewed. No audio was extracted.")


# --------------------------------------------------------------------------
# Steps 3 & 4 - protocols
# --------------------------------------------------------------------------
def parse_cm(zf, part: dict) -> list:
    """Line format: SPEAKER_ID UTT_ID - ATTACK_ID KEY
       e.g.  LA_0039 LA_E_2834763 - A11 spoof  /  LA_0031 LA_E_5932896 - - bonafide"""
    info = single_member(zf, part["cm"])
    utt_re = re.compile(part["utt"])
    rows, bad = [], 0
    for line in read_text_member(zf, info).splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 5:
            bad += 1
            continue
        spk, utt, _, attack, key = parts
        if not (ID_RE.match(spk) and utt_re.match(utt) and ATTACK_RE.match(attack)
                and key in ("bonafide", "spoof")):
            bad += 1
            continue
        if (key == "bonafide") != (attack == "-"):
            bad += 1
            continue
        rows.append({"speaker_id": spk, "file_id": utt,
                     "attack_type": "bonafide" if attack == "-" else attack,
                     "label": key})
    if bad:
        print(f"  WARNING: skipped {bad} malformed CM protocol lines")
    if not rows:
        raise BuildError("CM protocol contained no valid rows.")
    print(f"  CM protocol: {info.filename} -> {len(rows):,} trials")
    return rows


def parse_gender(zf, partition: str) -> tuple:
    rx = gender_file_re(partition)
    members = find_members(zf, lambda n: bool(rx.search(n)))
    found = {rx.search(PurePosixPath(m.filename).name).group(1).lower(): m for m in members}
    if set(found) != {"female", "male"} or len(members) != 2:
        asv = [i.filename for i in zf.infolist() if ".asv." in i.filename.lower()]
        raise BuildError(
            f"Could not find exactly one female and one male {partition} ASV "
            "enrolment file. ASV protocol files present:\n  "
            + "\n  ".join(asv or ["(none)"])
            + "\nGender will not be guessed - stopping.")
    gender, conflicts = {}, set()
    for g, info in sorted(found.items()):
        n = 0
        for line in read_text_member(zf, info).splitlines():
            parts = line.split()
            if not parts or not ID_RE.match(parts[0]):
                continue
            if parts[0] in gender and gender[parts[0]] != g:
                conflicts.add(parts[0])
            gender[parts[0]] = g
            n += 1
        print(f"  gender source: {info.filename} -> {n} entries")
    if conflicts:
        raise BuildError(f"Speakers listed as BOTH male and female: {sorted(conflicts)}")
    return gender, [found["female"].filename, found["male"].filename]


# --------------------------------------------------------------------------
# Step 5 - balanced selection
# --------------------------------------------------------------------------
def pick_spread(cands: list, n: int, rng: random.Random, usage: dict = None) -> list:
    """Pick n rows, round-robin over speakers; least-used speakers first."""
    usage = usage or {}
    by_spk = defaultdict(list)
    for r in cands:
        by_spk[r["speaker_id"]].append(r)
    for v in by_spk.values():
        rng.shuffle(v)
    speakers = sorted(by_spk)
    rng.shuffle(speakers)
    speakers.sort(key=lambda s: usage.get(s, 0))
    out = []
    while len(out) < n and any(by_spk.values()):
        for s in speakers:
            if by_spk[s] and len(out) < n:
                out.append(by_spk[s].pop())
    return out


def select(rows: list, gender: dict, seed: int, per_cell: int) -> tuple:
    rng = random.Random(seed)
    tagged, unknown = [], set()
    for r in rows:
        g = gender.get(r["speaker_id"])
        if g is None:
            unknown.add(r["speaker_id"])
            continue
        tagged.append({**r, "gender": g})
    stats = {"speakers_without_gender": sorted(unknown)}
    if unknown:
        print(f"  NOTE: {len(unknown)} speaker(s) have no gender entry and were "
              f"excluded: {sorted(unknown)}")

    # ---- availability report (always printed) ----
    attacks = sorted({r["attack_type"] for r in tagged if r["label"] == "spoof"})
    print("  clips available (after gender filter):")
    for g in ("male", "female"):
        n_spk = len({r["speaker_id"] for r in tagged if r["gender"] == g})
        n_bona = sum(r["label"] == "bonafide" and r["gender"] == g for r in tagged)
        per_atk = {a: sum(r["attack_type"] == a and r["gender"] == g for r in tagged)
                   for a in attacks}
        print(f"    {g:6s}: {n_spk} speakers | genuine {n_bona:,} | spoofed per attack "
              + ", ".join(f"{a}:{c}" for a, c in per_atk.items()))
        if n_bona < per_cell:
            raise BuildError(f"Only {n_bona} genuine {g} clips available; "
                             f"lower --per-cell to {n_bona} or less.")

    selected = []
    for g in ("male", "female"):
        cands = [r for r in tagged if r["label"] == "bonafide" and r["gender"] == g]
        selected += pick_spread(cands, per_cell, rng)

    rng.shuffle(attacks)
    print(f"  attack types: {len(attacks)} -> {sorted(attacks)}")
    # Male cycles from attacks[0]; female starts at offset per_cell so that, for
    # small sets (eval, 10 of 13), the two genders together cover every attack.
    plans = {
        "male": [attacks[i % len(attacks)] for i in range(per_cell)],
        "female": [attacks[(per_cell + i) % len(attacks)] for i in range(per_cell)],
    }
    by_cell = defaultdict(list)                  # precomputed candidate lists
    for r in tagged:
        if r["label"] == "spoof":
            by_cell[(r["gender"], r["attack_type"])].append(r)
    for g, plan in plans.items():
        need = defaultdict(int)
        for atk in plan:
            need[atk] += 1
        for atk, k in need.items():
            if len(by_cell[(g, atk)]) < k:
                raise BuildError(f"Need {k} spoofed {g} clips for {atk}, only "
                                 f"{len(by_cell[(g, atk)])} available; lower --per-cell.")
        usage, taken = defaultdict(int), set()
        for atk in plan:
            cands = [r for r in by_cell[(g, atk)] if r["file_id"] not in taken]
            pick = pick_spread(cands, 1, rng, usage)[0]
            usage[pick["speaker_id"]] += 1
            taken.add(pick["file_id"])
            selected.append(pick)
    stats["attack_plan_counts"] = {g: {a: p.count(a) for a in sorted(set(p))}
                                   for g, p in plans.items()}
    return selected, stats


# --------------------------------------------------------------------------
# Step 6 - copy clips (no extractall; output names never come from the zip)
# --------------------------------------------------------------------------
def copy_clips(zf, selected: list, out_dir: Path, part: dict, per_cell: int) -> None:
    folder = part["folder"]
    flac_index = {PurePosixPath(i.filename).name: i for i in zf.infolist()
                  if i.filename.lower().endswith(".flac")
                  and folder in i.filename.replace("\\", "/").lower()}
    width = max(2, len(str(per_cell)))
    counters = defaultdict(int)
    written = []
    try:
        for r in selected:
            info = flac_index.get(f"{r['file_id']}.flac")
            if info is None:
                raise BuildError(f"Audio for {r['file_id']} not found in {folder} folder.")
            if info.file_size > MAX_CLIP_BYTES:
                raise BuildError(f"{info.filename} too large ({info.file_size:,} bytes).")
            prefix = "genuine" if r["label"] == "bonafide" else "cloned"
            counters[(prefix, r["gender"])] += 1
            new_name = (f"{part['prefix']}{prefix}_{r['gender']}_"
                        f"{counters[(prefix, r['gender'])]:0{width}d}.flac")
            data = zf.read(info)                      # CRC checked by zipfile
            if len(data) > MAX_CLIP_BYTES:
                raise BuildError(f"{info.filename} decompressed beyond limit.")
            if data[:4] != b"fLaC":
                raise BuildError(f"{info.filename} is not a FLAC file (bad header).")
            dest = out_dir / new_name
            dest.write_bytes(data)
            written.append(dest)
            r["new_name"] = new_name
            r["sha256"] = hashlib.sha256(data).hexdigest()
    except BaseException:
        for p in written:                    # all-or-nothing
            p.unlink(missing_ok=True)
        try:
            out_dir.rmdir()
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("la_zip", type=Path, help="path to the official LA.zip")
    ap.add_argument("--partition", choices=sorted(PARTITIONS), default="eval")
    ap.add_argument("--per-cell", type=int, default=None,
                    help="clips per (label, gender) cell (default: eval 10, dev 300)")
    ap.add_argument("--out", type=Path, default=None,
                    help="output folder (default: ./test_set for eval, ./calib_set for dev)")
    ap.add_argument("--seed", type=int, default=692)
    ap.add_argument("--licence-reviewed", "--license-reviewed", action="store_true",
                    help="continue if ODC-By text is not auto-detected "
                         "(only after you have reviewed the licence yourself)")
    ap.add_argument("--expected-md5", default=OFFICIAL_LA_ZIP_MD5, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)

    part = PARTITIONS[args.partition]
    per_cell = args.per_cell or part["default_per_cell"]
    if not 1 <= per_cell <= MAX_PER_CELL:
        print(f"ERROR: --per-cell must be between 1 and {MAX_PER_CELL}.")
        return 2
    zip_path = args.la_zip.expanduser().resolve()
    out_dir = (args.out or Path(part["default_out"])).expanduser().resolve()
    if not zip_path.is_file():
        print(f"ERROR: {zip_path} does not exist or is not a file.")
        return 2
    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"ERROR: {out_dir} already exists and is not empty. "
              "Move or delete it first (refusing to overwrite evidence).")
        return 2

    try:
        print(f"[1/7] Verifying MD5 of {zip_path}")
        md5 = verify_md5(zip_path, args.expected_md5)
        print(f"  MD5 OK: {md5}")
        with zipfile.ZipFile(zip_path) as zf:
            print("[2/7] Licence check")
            licence_result = check_licence(zf, args.licence_reviewed)
            print(f"[3/7] Parsing {args.partition} CM protocol")
            rows = parse_cm(zf, part)
            print(f"[4/7] Reading speaker gender from {args.partition} ASV protocol files")
            gender, gender_files = parse_gender(zf, args.partition)
            print(f"  speakers with gender: {sum(v == 'male' for v in gender.values())} male, "
                  f"{sum(v == 'female' for v in gender.values())} female")
            print(f"[5/7] Selecting {per_cell} per cell (seed={args.seed})")
            selected, stats = select(rows, gender, args.seed, per_cell)
            print(f"[6/7] Copying {len(selected)} clips to {out_dir}")
            out_dir.mkdir(parents=True, exist_ok=True)
            copy_clips(zf, selected, out_dir, part, per_cell)
    except (BuildError, zipfile.BadZipFile) as e:
        print(f"\nERROR: {e}")
        return 1

    print("[7/7] Writing manifest.csv and provenance.txt")
    selected.sort(key=lambda r: r["new_name"])
    fields = ["new_name", "original_file_id", "speaker_id", "gender",
              "attack_type", "label", "sha256"]
    with (out_dir / "manifest.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        for r in selected:
            w.writerow({"new_name": r["new_name"], "original_file_id": r["file_id"],
                        "speaker_id": r["speaker_id"], "gender": r["gender"],
                        "attack_type": r["attack_type"],
                        "label": "genuine" if r["label"] == "bonafide" else "cloned",
                        "sha256": r["sha256"]})

    attacks_used = sorted({r["attack_type"] for r in selected if r["label"] == "spoof"})
    total_bytes = sum((out_dir / r["new_name"]).stat().st_size for r in selected)
    prov = [
        "DeepGuard subset provenance",
        f"created_utc: {_dt.datetime.now(_dt.timezone.utc).isoformat(timespec='seconds')}",
        "builder_version: 2",
        "source: ASVspoof 2019 LA, Edinburgh DataShare handle 10283/3336",
        f"la_zip_md5: {md5} (verified against published value)",
        f"licence: {licence_result}",
        "attribution: Todisco et al., 'ASVspoof 2019: Future Horizons in Spoofed "
        "and Fake Audio Detection', Proc. Interspeech 2019; Wang et al., "
        "Computer Speech & Language 64, 2020",
        f"partition: {args.partition} only",
        f"purpose: {'threshold calibration' if args.partition == 'dev' else 'evaluation'}",
        f"per_cell: {per_cell} (total {len(selected)})",
        f"gender_source: {', '.join(gender_files)}",
        f"speakers_excluded_no_gender: {stats['speakers_without_gender'] or 'none'}",
        f"selection_seed: {args.seed}",
        f"attack_types_covered ({len(attacks_used)}): {', '.join(attacks_used)}",
        f"attack_counts: {stats['attack_plan_counts']}",
        f"speakers_used: {len({r['speaker_id'] for r in selected})}",
        f"total_audio_bytes: {total_bytes}",
        f"python: {sys.version.split()[0]}",
    ]
    (out_dir / "provenance.txt").write_text("\n".join(prov) + "\n", encoding="utf-8")

    cells = defaultdict(int)
    for r in selected:
        cells[("genuine" if r["label"] == "bonafide" else "cloned", r["gender"])] += 1
    print("\nDONE. Summary:")
    for k in sorted(cells):
        print(f"  {k[0]:9s} {k[1]:6s}: {cells[k]}")
    print(f"  attack types covered: {len(attacks_used)} -> {', '.join(attacks_used)}")
    print(f"  output: {out_dir}  ({total_bytes / 1e6:.1f} MB)")
    print("\n" + "=" * 70)
    print("REMINDER: LA.zip was NOT deleted. Once you have checked the output,")
    print(f"delete it manually to free ~7.6 GB:\n  {zip_path}")
    print(f"Upload ONLY the {out_dir.name} folder (zipped).")
    print("=" * 70)
    return 0


if __name__ == "__main__":
    sys.exit(main())
