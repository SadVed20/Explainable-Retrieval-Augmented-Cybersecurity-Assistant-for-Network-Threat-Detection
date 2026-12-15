# Explainable Retrieval-Augmented Cybersecurity Assistant for Network Threat Detection

**Week 1 · NSL-KDD data preparation and validation**

This project prepares network connection records for an explainable threat detection assistant. The current release validates local NSL-KDD files, maps attack labels, and measures overlap between the training and test sets. Model training, retrieval, and explanation generation are future stages.

The audit runs offline after setup. It preserves the source files, row order, and train/test split.

[Setup](#setup) · [Input files](#input-files) · [Run the audit](#run-the-audit) · [Results](#results) · [Tests](#tests) · [Troubleshooting](#troubleshooting)

## Setup

Use **Python 3.11 or newer**. Clone the repository or extract its ZIP archive, then open a terminal in the directory containing `run_week1.py`.

Create a virtual environment and install the dependencies for your operating system. Use the same terminal for the remaining steps.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**macOS or Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Run the [tests](#tests) to check your installation. They use temporary files and leave the included datasets unchanged.

## Input files

The repository includes the full NSL-KDD training and test partitions. After setup, you can [run the audit](#run-the-audit) directly or open the processed CSV files for analysis.

| Split | Raw TXT · 43 fields | Processed CSV · 45 columns | Records |
|---|---|---|---:|
| Train | [KDDTrain+.txt](datasets/raw/NSL_KDD/KDDTrain+.txt) | [nsl_kdd_train.csv](datasets/processed/nsl_kdd_train.csv) | 125,973 |
| Test | [KDDTest+.txt](datasets/raw/NSL_KDD/KDDTest+.txt) | [nsl_kdd_test.csv](datasets/processed/nsl_kdd_test.csv) | 22,544 |

The raw TXT files contain comma-separated records without headers. The processed CSVs include a header and two additional columns, `attack_family` and `binary_label`. The audit reads the TXT files by default and recreates the CSVs locally.

For your own inputs, use comma-separated UTF-8 files with a `.txt` or `.csv` extension. The script reads local files only.

- Each record has **43 fields** consisting of 41 connection features, an attack label, and a difficulty score from 0 to 21.
- Headerless files use the [field order in the schema](src/schema.py).
- Files with headers can list the fields in any order. The [dataset protocol](documentation/dataset_protocol.md) covers accepted column names, numeric ranges, and label mappings.

## Run the audit

For the full split, run the default command.

```console
python run_week1.py
```

The audit checks the total and normal record counts for each default file. A successful run on the full split produces the following counts.

| Split | Records | Normal | Attack |
|---|---:|---:|---:|
| Train | 125,973 | 67,343 | 58,630 |
| Test | 22,544 | 9,711 | 12,833 |

### Custom filenames or smaller samples

Pass the paths directly. Replace the example filenames with your own.

```console
python run_week1.py --train "datasets/train.csv" --test "datasets/test.txt"
```

An explicit path skips the fixed record counts for that file only. The schema, value, and label checks still apply. Use `python run_week1.py --help` to view the available options.

**Custom runs replace the two tracked CSV files in `datasets/processed/`.** Run `python run_week1.py` with the original TXT files to restore the full split before committing changes.

### Jupyter notebook

Run `python -m jupyter lab` and open [week1_dataset_analysis.ipynb](notebooks/week1_dataset_analysis.ipynb). Select the project environment and choose **Run All**. Leave `train_path` and `test_path` set to `None` for the default files, or set them to your local paths before running the audit cell.

## Results

Open `reports/week1_report.md` after a successful run. The command line and notebook refresh the same outputs.

| Output | What to check |
|---|---|
| `datasets/processed/nsl_kdd_train.csv` and `nsl_kdd_test.csv` | Each row has the original 43 fields plus `attack_family` and `binary_label`. |
| `reports/dataset_summary.csv` | Row counts, duplicate records, repeated feature vectors, and file checksums |
| `reports/feature_availability.csv` | Feature types, distinct values, and columns that are constant in training |
| `reports/attack_mapping.csv` | Family and binary labels for all 40 known labels, with counts by split |
| `reports/attack_distribution.csv`, `reports/binary_distribution.csv`, and `reports/figures/` | Class counts and comparison charts |
| `reports/verification.json` | Verification status, input file hashes, test-only attack labels, and train/test overlap |

The full split contained **17 attack labels seen only in testing**. Of the 22,544 test records, **664 matched a training record on all 41 features**. The comparison excludes labels and difficulty. These counts describe the dataset and do not measure detection accuracy.

## Tests

```console
python -m unittest discover -s tests -v
```

The suite checks input parsing, label mapping, validation errors, file preservation, and report generation. See [Verifying a run](documentation/test_status.md) for independent checks on your local results.

## Troubleshooting

| Symptom | Action |
|---|---|
| A training or test file is missing | Check the folder and filename, including the `+` sign, or pass its path explicitly. |
| Both TXT and CSV files exist for one split | Use `--train` or `--test` to select the intended file. |
| A row has the wrong number of fields | Check the comma delimiter and use a 43-column raw input. Processed CSVs contain 45 columns. |
| A sample fails the expected row count | Pass the sample path explicitly to allow a different split size. |
| An attack label is unmapped | Check the spelling against [the label map](src/schema.py) before rerunning. |

If validation fails, the existing reports still describe the previous successful run. Check the input filenames and hashes in `reports/verification.json` before using those results.
