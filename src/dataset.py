"""Read and validate local NSL-KDD partitions."""

import csv
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd

from src.schema import ATTACK_MAPPING, CATEGORICAL, COLUMNS, FILES

EXTENSIONS = (".txt", ".csv")
TEXT_FIELDS = CATEGORICAL | {"attack_label"}
HEADER_ALIASES = {
    "class": "attack_label",
    "label": "attack_label",
    "attack": "attack_label",
    "difficulty_level": "difficulty",
}


def local_file(filename: str | Path) -> Path:
    name = str(filename)
    if "://" in name or name.startswith(("//", "\\\\")):
        raise ValueError("Use a local TXT or CSV file for each partition.")
    path = Path(name).expanduser()
    if path.suffix.lower() not in EXTENSIONS:
        raise ValueError(f"{path.name}: expected a .txt or .csv file")
    if not path.is_file():
        raise FileNotFoundError(f"Local file not found: {path}")
    return path


def find_partition(folder: Path, split: str) -> Path:
    stem = FILES[split]
    candidates = [folder / (stem + ext) for ext in EXTENSIONS]
    found = [path for path in candidates if path.is_file()]
    option = f"--{split.lower()}"
    if not found:
        raise FileNotFoundError(
            f"Place {stem}.txt or {stem}.csv in {folder}, or specify {option} PATH."
        )
    if len(found) > 1:
        raise ValueError(f"Found both {stem}.txt and {stem}.csv. Select one with {option} PATH.")
    return found[0]


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def parse_header(first_row: list[str], path: Path) -> list[str] | None:
    names = [field.strip().lower().replace(" ", "_") for field in first_row]
    names = [HEADER_ALIASES.get(name, name) for name in names]
    if not {"duration", "protocol_type", "attack_label"}.intersection(names):
        return None
    missing = set(COLUMNS) - set(names)
    if missing:
        raise ValueError(f"{path.name}: missing or misspelled columns: {', '.join(sorted(missing))}")
    return names


def read_rows(path: Path) -> pd.DataFrame:
    # Check widths before pandas can pad short rows or infer an index from extra fields.
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        header = None
        count = 0
        try:
            for count, row in enumerate(reader, start=1):
                if len(row) != len(COLUMNS):
                    raise ValueError(
                        f"{path.name}: line {reader.line_num} has {len(row)} fields, "
                        f"expected {len(COLUMNS)} comma-separated fields"
                    )
                if count == 1:
                    header = parse_header(row, path)
        except csv.Error as exc:
            raise ValueError(f"{path.name}: line {reader.line_num}: {exc}") from exc
        if count == int(header is not None):
            raise ValueError(f"{path.name}: no data rows")

        stream.seek(0)
        frame = pd.read_csv(
            stream,
            header=0 if header else None,
            names=header or COLUMNS,
            dtype={field: str for field in TEXT_FIELDS},
            keep_default_na=False,
        )
    return frame[COLUMNS]


def validate_numeric(values: pd.Series, path: Path) -> pd.Series:
    field = values.name
    numbers = pd.to_numeric(values, errors="coerce")
    if field == "difficulty":
        valid = numbers.between(0, 21) & (numbers % 1 == 0)
        rule = "an integer from 0 to 21"
    elif field.endswith("_rate"):
        valid = numbers.between(0, 1)
        rule = "a rate from 0 to 1"
    else:
        valid = (numbers >= 0) & (numbers % 1 == 0)
        rule = "a non-negative integer"

    invalid = ~np.isfinite(numbers) | ~valid
    if invalid.any():
        index = invalid.idxmax()
        raise ValueError(
            f"{path.name}: record {index + 1}, {field} must be {rule}, got {values[index]!r}"
        )
    return numbers


def load_partition(filename: str | Path, expected: tuple[int, int] | None = None) -> pd.DataFrame:
    path = local_file(filename)
    frame = read_rows(path)
    if expected and len(frame) != expected[0]:
        raise ValueError(f"{path.name}: expected {expected[0]} records, found {len(frame)}")

    for field in COLUMNS:
        if field in TEXT_FIELDS:
            frame[field] = frame[field].str.strip()
            empty = frame[field].eq("")
            if empty.any():
                raise ValueError(f"{path.name}: record {empty.idxmax() + 1}, empty {field}")
        else:
            frame[field] = validate_numeric(frame[field], path)

    frame["attack_label"] = frame["attack_label"].str.lower().str.removesuffix(".")
    frame["attack_family"] = frame["attack_label"].map(ATTACK_MAPPING)
    unknown = frame.loc[frame["attack_family"].isna(), "attack_label"].unique()
    if len(unknown):
        raise ValueError(f"{path.name}: unmapped attack labels: {sorted(unknown)}")

    frame["binary_label"] = frame["attack_family"].ne("Normal").astype("int8")
    normal = frame["binary_label"].eq(0).sum()
    if expected and normal != expected[1]:
        raise ValueError(f"{path.name}: expected {expected[1]} normal records, found {normal}")
    return frame
