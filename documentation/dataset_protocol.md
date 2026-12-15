# NSL-KDD data protocol

## Input

Each record describes one connection. The 41 features consist of 9 basic, 13 content, 9 time-based and 10 host-based fields. The last two raw columns hold the attack name and difficulty score.

Both TXT and CSV use the same comma-separated format. A header is optional. Use the names in [the schema](../src/schema.py) for named columns. The reader ignores case and surrounding spaces in headers and treats spaces within names as underscores.

| Field | Accepted alternatives |
|---|---|
| `attack_label` | `label`, `class`, `attack` |
| `difficulty` | `difficulty_level` |

Each header must identify all 43 columns exactly once. With no header, the reader uses the order in the schema. The 45-column processed exports already contain derived labels and cannot be used as raw inputs.

## Validation

- Every record must contain 43 fields. Empty files and header-only files fail validation.
- The text fields `protocol_type`, `service`, `flag` and `attack_label` must contain a value.
- Numeric values must be finite. Rates must lie between 0 and 1 inclusive. Other numeric features must be non-negative integers. Difficulty must be an integer from 0 to 21.
- The default files must match the total and normal row counts in [the reference table](../README.md#run-the-audit). Explicit file paths allow samples of any size.
- The audit compares the input checksums before and after processing. The checksums identify which local files produced the reports.

## Label mapping

The reader trims surrounding whitespace, lowercases the attack name and removes a trailing period. An unrecognized label stops the audit. The processed CSVs add two fields.

| `attack_family` | Meaning | `binary_label` |
|---|---|---:|
| Normal | Normal connection | 0 |
| DoS | Denial of service | 1 |
| Probe | Probing | 1 |
| R2L | Remote to local | 1 |
| U2R | User to root | 1 |

The project follows the family assignments in *Sensors* 25(8), 2614 (2025), Table 3. In particular, `worm` maps to R2L and `httptunnel` maps to U2R. Each run writes all 40 labels and their observed counts to `reports/attack_mapping.csv`.

## Interpreting the split

A duplicate row repeats all 43 normalized fields within one file. A repeated feature vector matches on the 41 features alone. The cross-split overlap counts each test row once if its features occur anywhere in training. The audit keeps all records in their original order.

For later experiments, create validation folds from the training split. Fit preprocessing and build retrieval indexes within the training data. Exclude `attack_label`, `attack_family`, `binary_label` and `difficulty` from predictors. Reserve the test split for evaluation.

These files contain connection summaries. They lack packet payloads, IP addresses and timestamps. The audit measures data quality and class distribution. Model performance requires a separate evaluation.
