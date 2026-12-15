"""Verify local NSL-KDD train and test files and write the Week 1 reports."""

import argparse
import sys
from pathlib import Path

import pandas as pd

from src.dataset import find_partition, load_partition, local_file, sha256
from src.reports import write_outputs
from src.schema import (
    ATTACK_MAPPING,
    CATEGORICAL,
    COLUMNS,
    EXPECTED,
    FAMILIES,
    FEATURE_GROUPS,
    FEATURES,
)

ROOT = Path(__file__).resolve().parents[1]


def summarize(split, frame, path, digest):
    attacks = int(frame["binary_label"].sum())
    return {
        "dataset": "NSL-KDD",
        "partition": split,
        "source_file": path.name,
        "records": len(frame),
        "input_features": len(FEATURES),
        "raw_columns": len(COLUMNS),
        "missing_values": int(frame[COLUMNS].isna().sum().sum()),
        "duplicate_records": int(frame[COLUMNS].duplicated().sum()),
        "duplicate_feature_vectors": int(frame[FEATURES].duplicated().sum()),
        "normal_records": len(frame) - attacks,
        "attack_records": attacks,
        "unique_labels": frame["attack_label"].nunique(),
        "sha256": digest,
    }


def feature_stats(frames):
    rows = []
    for group, fields in FEATURE_GROUPS.items():
        for name, description in fields.items():
            row = {
                "feature_name": name,
                "description": description,
                "feature_group": group,
                "feature_type": "Categorical" if name in CATEGORICAL else "Numerical",
            }
            for split, frame in frames.items():
                column = frame[name]
                prefix = split.lower()
                row[f"{prefix}_available"] = name in frame
                row[f"{prefix}_data_type"] = str(column.dtype)
                row[f"{prefix}_missing"] = int(column.isna().sum())
                row[f"{prefix}_unique_values"] = column.nunique()
            row["constant_in_train"] = row["train_unique_values"] == 1
            rows.append(row)
    return pd.DataFrame(rows)


def class_counts(frames, field, classes):
    return pd.DataFrame({
        split: frame[field].value_counts().reindex(classes, fill_value=0)
        for split, frame in frames.items()
    })


def label_counts(frames):
    counts = class_counts(frames, "attack_label", sorted(ATTACK_MAPPING))
    counts = counts.rename(columns={"Train": "train_count", "Test": "test_count"})
    counts.insert(0, "attack_family", counts.index.map(ATTACK_MAPPING))
    counts.insert(1, "binary_label", counts["attack_family"].ne("Normal").astype(int))
    counts["test_only"] = counts["train_count"].eq(0) & counts["test_count"].gt(0)
    return counts.reset_index()


def feature_overlap(train, test):
    # Count matching test rows once each, even if a vector repeats in training.
    train_keys = pd.MultiIndex.from_frame(train[FEATURES].drop_duplicates())
    test_keys = pd.MultiIndex.from_frame(test[FEATURES])
    return int(test_keys.isin(train_keys).sum())


def audit(root=ROOT, *, train_path=None, test_path=None):
    """Use the full partition checks for default files and allow custom sample sizes."""
    root = Path(root)
    raw = root / "datasets/raw/NSL_KDD"
    supplied = {"Train": train_path, "Test": test_path}
    paths = {
        split: find_partition(raw, split) if path is None else local_file(path)
        for split, path in supplied.items()
    }
    if paths["Train"].samefile(paths["Test"]):
        raise ValueError("Choose separate files for training and testing.")

    hashes = {split: sha256(path) for split, path in paths.items()}
    frames = {
        split: load_partition(path, EXPECTED[split] if supplied[split] is None else None)
        for split, path in paths.items()
    }
    train, test = frames["Train"], frames["Test"]
    summary = pd.DataFrame([
        summarize(split, frame, paths[split], hashes[split])
        for split, frame in frames.items()
    ])
    mapping = label_counts(frames)
    unseen = mapping.loc[mapping["test_only"] & mapping["binary_label"].eq(1), "attack_label"]
    checks = {
        "status": "passed",
        "source_files": {split: path.name for split, path in paths.items()},
        "reference_counts_checked": [split for split, path in supplied.items() if path is None],
        "train_unique_labels": int(train["attack_label"].nunique()),
        "test_unique_labels": int(test["attack_label"].nunique()),
        "unseen_attack_labels": unseen.tolist(),
        "unseen_attack_count": len(unseen),
        "test_rows_matching_train_features": feature_overlap(train, test),
        "sha256": hashes,
    }
    distribution = class_counts(frames, "attack_family", FAMILIES)
    binary = class_counts(frames, "binary_label", [0, 1])
    binary.index = ["Normal", "Attack"]
    features = feature_stats(frames)

    for split, path in paths.items():
        if sha256(path) != hashes[split]:
            raise RuntimeError(f"{path.name} changed during verification. Run the audit again.")

    tables = {
        "dataset_summary": summary,
        "feature_availability": features,
        "attack_mapping": mapping,
        "attack_distribution": distribution,
        "binary_distribution": binary,
    }
    write_outputs(root, paths, frames, tables, checks)
    return {
        "train": train,
        "test": test,
        "summary": summary,
        "distribution": distribution,
        "features": features,
        "checks": checks,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train", metavar="PATH", help="Local training TXT or CSV of any size")
    parser.add_argument("--test", metavar="PATH", help="Local test TXT or CSV of any size")
    parser.add_argument("--offline", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        result = audit(train_path=args.train, test_path=args.test)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        return 1

    columns = ["partition", "source_file", "records", "normal_records", "attack_records"]
    print(result["summary"][columns].to_string(index=False))
    print(f"Verified both files. Report saved to {ROOT / 'reports/week1_report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
