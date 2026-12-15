import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from src.dataset import load_partition, sha256
from src.schema import ATTACK_MAPPING, COLUMNS, FEATURES
from src.week1 import audit, main


def record(label, duration=0):
    row = [0] * len(COLUMNS)
    row[:4] = [duration, "tcp", "http", "SF"]
    row[-2:] = [label, 21]
    return row


def write(path, rows, encoding="utf-8"):
    with path.open("w", newline="", encoding=encoding) as stream:
        csv.writer(stream).writerows(rows)


class Week1Tests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.raw = self.root / "datasets/raw/NSL_KDD"
        self.raw.mkdir(parents=True)
        self.train = self.raw / "KDDTrain+.txt"
        self.test = self.raw / "KDDTest+.csv"

    def test_schema_and_labels(self):
        self.assertEqual(len(set(FEATURES)), 41)
        self.assertEqual(len(COLUMNS), 43)
        self.assertEqual(len(ATTACK_MAPPING), 40)
        self.assertEqual(ATTACK_MAPPING["normal"], "Normal")
        self.assertEqual(ATTACK_MAPPING["httptunnel"], "U2R")
        self.assertEqual(ATTACK_MAPPING["worm"], "R2L")
        write(self.train, [record(label) for label in ATTACK_MAPPING])
        frame = load_partition(self.train, (40, 1))
        self.assertEqual(frame.shape, (40, 45))
        self.assertEqual(frame.binary_label.sum(), 39)
        self.assertEqual(set(frame.attack_family), set(ATTACK_MAPPING.values()))

    def test_reordered_header_and_label_normalization(self):
        header = FEATURES + [" Class ", "Difficulty Level"]
        row = record(" NePtune. ", 42)
        write(self.test, [header[::-1], row[::-1]], encoding="utf-8-sig")
        frame = load_partition(self.test)
        self.assertEqual(list(frame.columns[:43]), COLUMNS)
        self.assertEqual(frame.loc[0, "duration"], 42)
        self.assertEqual(frame.loc[0, "attack_label"], "neptune")
        self.assertEqual(frame.loc[0, "attack_family"], "DoS")

    def test_invalid_rows(self):
        cases = [
            ([], "no data rows"),
            ([COLUMNS], "no data rows"),
            ([COLUMNS, record("normal")[:-1]], "line 2 has 42 fields"),
            ([record("normal") + [0]], "line 1 has 44 fields"),
            ([record("unknown")], "unmapped"),
            ([COLUMNS[:-1] + ["duration"], record("normal")], "difficulty"),
        ]
        for rows, message in cases:
            with self.subTest(message=message):
                write(self.test, rows)
                with self.assertRaisesRegex(ValueError, message):
                    load_partition(self.test)

    def test_invalid_fields(self):
        for field, value in [
            ("duration", "oops"),
            ("duration", ""),
            ("src_bytes", "inf"),
            ("count", -1),
            ("service", " "),
            ("serror_rate", 1.1),
            ("difficulty", 22),
            ("difficulty", 1.5),
        ]:
            with self.subTest(field=field, value=value):
                row = record("normal")
                row[COLUMNS.index(field)] = value
                write(self.train, [row])
                with self.assertRaisesRegex(ValueError, field):
                    load_partition(self.train)

    def test_reference_counts(self):
        write(self.train, [record("normal")])
        with self.assertRaisesRegex(ValueError, "expected 2 records"):
            load_partition(self.train, (2, 1))
        with self.assertRaisesRegex(ValueError, "expected 0 normal records"):
            load_partition(self.train, (1, 0))

    def test_missing_file(self):
        with self.assertRaisesRegex(FileNotFoundError, "--train"):
            audit(self.root)
        self.assertFalse((self.root / "reports").exists())

    def test_ambiguous_files_require_an_explicit_choice(self):
        self.train.touch()
        self.train.with_suffix(".csv").touch()
        with self.assertRaisesRegex(ValueError, "--train"):
            audit(self.root)

    def test_local_files_only(self):
        for name in ["https://example.invalid/train.csv", r"\\server\share\train.txt", "data.zip"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                load_partition(name)

    def test_same_partition_rejected(self):
        write(self.test, [record("normal")])
        with self.assertRaisesRegex(ValueError, "separate files"):
            audit(self.root, train_path=self.test, test_path=self.test)

    def test_cli_reports_invalid_path(self):
        errors = io.StringIO()
        with redirect_stderr(errors):
            status = main(["--train", str(self.root / "absent.csv")])
        self.assertEqual(status, 1)
        self.assertIn("absent.csv", errors.getvalue())

    def test_custom_paths_preserve_inputs_and_previous_results_on_error(self):
        train = self.root / "train sample.csv"
        test = self.root / "test sample.txt"
        write(train, [record("neptune")])
        write(test, [COLUMNS, record("normal")])
        result = audit(self.root, train_path=train, test_path=test)
        self.assertEqual(result["checks"]["reference_counts_checked"], [])
        self.assertEqual(result["checks"]["unseen_attack_labels"], [])
        report = self.root / "reports/verification.json"
        before = [sha256(train), sha256(report)]
        write(test, [record("invalid")])
        with self.assertRaisesRegex(ValueError, "unmapped"):
            audit(self.root, train_path=train, test_path=test)
        self.assertEqual([sha256(train), sha256(report)], before)

    def test_output_path_cannot_overwrite_an_input(self):
        train = self.root / "datasets/processed/nsl_kdd_train.csv"
        train.parent.mkdir(parents=True)
        write(train, [record("normal")])
        write(self.test, [record("neptune")])
        digest = sha256(train)
        with self.assertRaisesRegex(ValueError, "also an output"):
            audit(self.root, train_path=train, test_path=self.test)
        self.assertEqual(sha256(train), digest)

    def test_full_pipeline(self):
        write(self.train, [record("normal"), record("neptune", 1), record("neptune", 1)])
        write(self.test, [COLUMNS, record("normal"), record("httptunnel", 2)])
        hashes = [sha256(self.train), sha256(self.test)]
        with patch("src.week1.EXPECTED", {"Train": (3, 1), "Test": (2, 1)}):
            result = audit(self.root)

        self.assertEqual([sha256(self.train), sha256(self.test)], hashes)
        self.assertEqual(result["checks"]["reference_counts_checked"], ["Train", "Test"])
        self.assertEqual(result["checks"]["unseen_attack_labels"], ["httptunnel"])
        self.assertEqual(result["checks"]["test_rows_matching_train_features"], 1)
        self.assertEqual(result["summary"].iloc[0].duplicate_records, 1)
        self.assertEqual(result["distribution"].loc["U2R", "Test"], 1)

        for name, size in [("train", 3), ("test", 2)]:
            path = self.root / f"datasets/processed/nsl_kdd_{name}.csv"
            self.assertEqual(pd.read_csv(path).shape, (size, 45))
        reports = self.root / "reports"
        self.assertEqual(len(pd.read_csv(reports / "feature_availability.csv")), 41)
        self.assertEqual(len(pd.read_csv(reports / "attack_mapping.csv")), 40)
        checks = json.loads((reports / "verification.json").read_text(encoding="utf-8"))
        self.assertEqual(checks, result["checks"])
        self.assertEqual(checks["status"], "passed")
        for name in ["attack_distribution.png", "binary_distribution.png"]:
            self.assertGreater((reports / "figures" / name).stat().st_size, 0)
        self.assertIn("httptunnel", (reports / "week1_report.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
