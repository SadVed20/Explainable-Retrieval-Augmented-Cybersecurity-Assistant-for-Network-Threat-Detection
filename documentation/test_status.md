# Verifying a run

Run the test suite from the project directory.

```powershell
python -m unittest discover -s tests -v
```

The tests use small files in temporary directories. They cover TXT and CSV parsing, reordered headers, label mapping, invalid values, ambiguous file choices and report generation. They also check that a failed validation leaves the previous results in place.

## Check the local files

Run `python run_week1.py` and review `reports/week1_report.md`. When using both default files, both splits should appear under `reference_counts_checked` in `reports/verification.json`.

Compare the row counts against `reports/dataset_summary.csv`. The normal and attack counts must add up to the row count for each split. Each processed CSV should have 45 columns and the same number of records as its input.

To verify the original files independently in PowerShell, compare the following hashes with the values in the summary.

```powershell
Get-FileHash -Algorithm SHA256 -Path datasets/raw/NSL_KDD/KDDTrain+.txt, datasets/raw/NSL_KDD/KDDTest+.txt
```

The notebook runs the same checks and refreshes the same reports. Select the same input files in both places when comparing results.
