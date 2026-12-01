# DeepGuard – Building the 40-clip test set on Windows

`build_test_set.py` uses **only the Python standard library**. You do not need
pip, a virtual environment, or any extra packages. It reads the 40 clips
straight out of `LA.zip` and **does not** extract the whole 7.6 GB archive.

---

## 1. Check that Python is installed

Open **PowerShell**: press `Win`, type `powershell`, then press Enter.

```powershell
py --version
```

* If you see `Python 3.8` or newer, go to step 2.
* If you get an error, install Python from https://www.python.org/downloads/windows/
  and tick **"Add python.exe to PATH"** in the installer. Close PowerShell, reopen it,
  and run `py --version` again.
  (If `py` still isn't recognised but `python --version` works, use `python`
  wherever these steps say `py`.)

## 2. Download LA.zip from the official source

1. In your browser, open https://datashare.ed.ac.uk/handle/10283/3336
2. Download **LA.zip**. Expected size: **7,640,952,520 bytes (about 7.1 GiB)**.
   Check that you have about 8 GB of free disk space.
3. Leave it where it lands, e.g. `C:\Users\<you>\Downloads\LA.zip`.

Optional quick check (the script also checks this):

```powershell
Get-FileHash "$env:USERPROFILE\Downloads\LA.zip" -Algorithm MD5
# Expected hash: 30C98F11D8B2BC21F2C257BFD78BB5C5
```

## 3. Put the script in a working folder

```powershell
mkdir "$env:USERPROFILE\deepguard" -Force
cd "$env:USERPROFILE\deepguard"
# Copy build_test_set.py into this folder (File Explorer is fine).
dir
```

You should see `build_test_set.py` in the listing.

## 4. Run it

```powershell
py build_test_set.py "$env:USERPROFILE\Downloads\LA.zip"
```

* Put **quotes** around the path, especially if it contains spaces.
* Checking the MD5 of 7.6 GB takes a few minutes. The progress percentage is shown.
* The output goes to `.\test_set` by default. To choose another folder:
  `py build_test_set.py "<path to LA.zip>" --out "D:\deepguard\test_set"`

### What you should see

```
[1/7] Verifying MD5 ...            -> MD5 OK: 30c98f11d8b2bc21f2c257bfd78bb5c5
[2/7] Licence check                -> licence text printed, then "ODC-By CONFIRMED in: ..."
[3/7] Parsing evaluation CM protocol
[4/7] Reading speaker gender from eval ASV protocol files
[5/7] Selecting balanced subset (seed=692)
[6/7] Copying 40 clips ...
[7/7] Writing manifest.csv and provenance.txt
DONE. Summary:  cloned/genuine x female/male = 10 each
REMINDER: LA.zip was NOT deleted ...
```

**Read the licence text printed in step 2** before you go on. That is your
own check that the dataset is ODC-By.

## 5. Check the output

```powershell
dir .\test_set
Import-Csv .\test_set\manifest.csv | Format-Table new_name, speaker_id, gender, attack_type, label
```

Expected: **40 `.flac` files + `manifest.csv` + `provenance.txt`**.

## 6. Upload, then delete LA.zip yourself

1. Upload the **whole `test_set` folder** (a few MB) to the DeepGuard session.
2. Once the upload is confirmed, delete the archive:

```powershell
Remove-Item "$env:USERPROFILE\Downloads\LA.zip"
```

---

## Troubleshooting

| Message | Meaning / fix |
|---|---|
| `MD5 MISMATCH` | The download is incomplete or corrupted. Delete it and download it again. Nothing was extracted. |
| `WARNING: size is ... official size is ...` | The download probably stopped early. Download it again. |
| `Could not confirm the ODC-By licence` | The licence text wasn't found inside the zip. Read the licence on the DataShare page. If it says ODC-By, re-run with `--licence-reviewed`, and tell the team you did. |
| `Could not find exactly one female and one male eval ASV enrolment file` | The protocol files aren't named or arranged as expected. **Send the team the file list the script printed.** Gender will not be guessed. |
| `already exists and is not empty` | A previous `test_set` folder is there. Rename it or delete it, then run again. |
| `is not a FLAC file` / `BadZipFile` | The archive is damaged. Download it again. Any partial output is deleted automatically. |
| `'py' is not recognized` | Use `python` instead, or reinstall Python with "Add to PATH" ticked. |
| Windows Defender / SmartScreen prompt | The script makes no network connections and writes only inside the output folder. Allow it if your policy permits. |

## What the script does NOT do

* No network access, and nothing to install.
* It never runs `extractall`. Output file names are built by the script itself,
  never taken from paths inside the zip, so a malicious archive can't write
  outside `test_set` (path traversal / "zip-slip").
* It does not delete `LA.zip`.
* It does not guess gender. Speakers missing from the gender files are
  left out and listed in `provenance.txt`.
