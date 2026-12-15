"""CSV exports, distribution charts and the Markdown audit report."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from matplotlib.figure import Figure
from matplotlib.ticker import MaxNLocator, StrMethodFormatter


def plot_counts(counts, title, path, *, log_scale=False):
    figure = Figure(figsize=(9, 5), layout="constrained")
    ax = figure.subplots()
    colors = {"Train": "#236580", "Test": "#c9652e"}
    for split, offset in [("Train", -0.19), ("Test", 0.19)]:
        bars = ax.bar(
            [i + offset for i in range(len(counts))],
            counts[split],
            width=0.36,
            label=split,
            color=colors[split],
        )
        ax.bar_label(bars, labels=[f"{n:,}" if n else "" for n in counts[split]], padding=4)

    ax.set_xticks(range(len(counts)), counts.index)
    ax.set_title(title, loc="left", pad=18, weight="bold")
    ax.set_axisbelow(True)
    ax.grid(axis="y", alpha=0.2)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.legend(loc="lower right", bbox_to_anchor=(1, 1), ncol=2, frameon=False)
    ax.margins(y=0.14)
    if log_scale:
        ax.set_yscale("log")
        ax.set_ylim(bottom=0.5)
        ax.set_ylabel("Records (log scale)")
    else:
        ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        ax.set_ylabel("Records")
    ax.yaxis.set_major_formatter(StrMethodFormatter("{x:,.0f}"))
    figure.savefig(path, dpi=180)


def format_report(summary, distribution, checks):
    lines = [
        "# Week 1 | NSL-KDD data audit",
        "",
        "| Split | File | Records | Normal | Attack | Labels | Duplicate rows | Repeated feature vectors |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary.itertuples():
        lines.append(
            f"| {row.partition} | `{row.source_file}` | {row.records:,} | "
            f"{row.normal_records:,} | {row.attack_records:,} | {row.unique_labels} | "
            f"{row.duplicate_records:,} | {row.duplicate_feature_vectors:,} |"
        )

    checked = checks["reference_counts_checked"]
    lines.extend([
        "",
        "Both files passed the field, value and label checks.",
        "Full partition counts verified for " + " and ".join(checked) + "."
        if checked else "The supplied files were checked without a fixed row count.",
        "",
        "## Class distribution",
        "",
        "| Family | Train | Test |",
        "|---|---:|---:|",
    ])
    for family, row in distribution.iterrows():
        lines.append(f"| {family} | {row['Train']:,} | {row['Test']:,} |")

    unseen = checks["unseen_attack_labels"]
    overlap = checks["test_rows_matching_train_features"]
    lines.extend([
        "",
        "## Train and test overlap",
        "",
        f"{overlap:,} test rows match a training row on all 41 features. "
        "The comparison excludes the label and difficulty. All rows retain their original split.",
        "",
        f"**Attack labels seen only in the test file ({len(unseen)})**",
        "",
        ", ".join(f"`{label}`" for label in unseen) or "None.",
        "",
        "Use the training split for fitting and validation. Reserve the test split for evaluation.",
        "",
        "The [file checksums](verification.json) identify the inputs for this run. "
        "See the [dataset protocol](../documentation/dataset_protocol.md) for the label mapping.",
        "",
    ])
    return "\n".join(lines)


def write_outputs(root, paths, frames, tables, checks):
    reports = Path("reports")
    processed = Path("datasets/processed")
    exports = {
        processed / f"nsl_kdd_{split.lower()}.csv": frame
        for split, frame in frames.items()
    }
    exports.update({reports / f"{name}.csv": table for name, table in tables.items()})
    for relative in exports:
        target = root / relative
        if target.exists() and any(target.samefile(source) for source in paths.values()):
            raise ValueError(f"Input file {target.name} is also an output. Move the input first.")

    # Finish all exports before replacing reports from a previous run.
    with TemporaryDirectory(dir=root) as directory:
        stage = Path(directory)
        figures = stage / reports / "figures"
        figures.mkdir(parents=True)
        (stage / processed).mkdir(parents=True)
        for relative, frame in exports.items():
            frame.to_csv(stage / relative, index=relative.stem.endswith("_distribution"))

        families = tables["attack_distribution"]
        plot_counts(
            families,
            "Connections by family",
            figures / "attack_distribution.png",
            log_scale=families.max().max() >= 100,
        )
        plot_counts(
            tables["binary_distribution"],
            "Normal and attack records",
            figures / "binary_distribution.png",
        )
        report = format_report(tables["dataset_summary"], families, checks)
        (stage / reports / "week1_report.md").write_text(report, encoding="utf-8")
        verification = stage / reports / "verification.json"
        verification.write_text(json.dumps(checks, indent=2) + "\n", encoding="utf-8")

        for file in stage.rglob("*"):
            if file.is_file() and file != verification:
                target = root / file.relative_to(stage)
                target.parent.mkdir(parents=True, exist_ok=True)
                file.replace(target)
        verification.replace(root / reports / "verification.json")
