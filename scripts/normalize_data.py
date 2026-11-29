#!/usr/bin/env python3
"""CLI utility to normalize raw identity datasets into canonical AccessAtlas tables.

Usage
-----
Normalize raw dataset:
python scripts/normalize_data.py --dataset c --input data/external/dataset_c --output data/normalized/dataset_c

Merge normalized datasets into unified corpus:
python scripts/normalize_data.py --merge --output data/normalized/unified
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from accessatlas.normalization.common import load_normalization_config
from accessatlas.normalization.pipeline import merge_normalized_datasets, normalize_dataset


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Normalize raw identity and access exports into canonical AccessAtlas Parquet tables."
    )
    parser.add_argument(
        "--merge",
        "-m",
        action="store_true",
        help="Merge normalized Baseline and Dataset C into a single unified dataset.",
    )
    parser.add_argument(
        "--dataset",
        "-d",
        required=False,
        default=None,
        choices=["c", "dataset_c", "a", "dataset_a"],
        help="Dataset identifier to normalize (e.g. 'c' or 'a'). Required unless --merge is used.",
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        default=None,
        help="Directory containing raw export files. Defaults to data/external/<dataset>.",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Output directory for normalized/unified Parquet tables.",
    )
    parser.add_argument(
        "--baseline-dir",
        type=Path,
        default=Path("data/processed"),
        help="Path to Baseline processed directory for merging. Defaults to data/processed.",
    )
    parser.add_argument(
        "--dataset-c-dir",
        type=Path,
        default=Path("data/normalized/dataset_c"),
        help="Path to normalized Dataset C directory for merging. Defaults to data/normalized/dataset_c.",
    )
    parser.add_argument(
        "--config",
        "-c",
        type=Path,
        default=None,
        help="Path to normalization.yaml configuration file.",
    )
    return parser.parse_args()


def main() -> int:
    """Execute normalization CLI."""
    args = parse_args()
    cfg = load_normalization_config(args.config)

    # 1. Dataset Unification / Merge mode
    if args.merge:
        output_dir = args.output or Path("data/normalized/unified")
        baseline_dir = args.baseline_dir
        dataset_c_dir = args.dataset_c_dir

        print("Merging normalized datasets into unified corpus...")
        print(f"  Baseline:  {baseline_dir}")
        print(f"  Dataset C: {dataset_c_dir}")
        print(f"  Output:    {output_dir}")

        try:
            merged_tables = merge_normalized_datasets(
                baseline_dir=baseline_dir,
                dataset_c_dir=dataset_c_dir,
                output_dir=output_dir,
                config=cfg,
            )
        except Exception as exc:
            print(f"Dataset merge failed: {exc}", file=sys.stderr)
            raise

        print("\nDataset Unification Complete:")
        print("-" * 50)
        print(f"{'Table':<30} {'Rows Merged':<15}")
        print("-" * 50)
        for name, df in sorted(merged_tables.items()):
            print(f"{name:<30} {len(df):<15}")
        print("-" * 50)
        print(f"All 23 unified tables successfully written to: {output_dir}\n")
        return 0

    # 2. Individual dataset normalization mode
    if not args.dataset:
        print(
            "Error: --dataset is required unless --merge is specified.",
            file=sys.stderr,
        )
        return 1

    ds_key = args.dataset.lower()
    full_name = "dataset_c" if ds_key in ("c", "dataset_c") else "dataset_a"

    input_dir = args.input or Path(f"data/external/{full_name}")
    output_dir = args.output or Path(f"data/normalized/{full_name}")

    if not input_dir.is_dir():
        print(f"Error: Raw dataset directory '{input_dir}' not found.", file=sys.stderr)
        return 1

    print(f"Normalizing {full_name}...")
    print(f"  Input:  {input_dir}")
    print(f"  Output: {output_dir}")

    try:
        reporter = normalize_dataset(
            dataset=full_name,
            input_dir=input_dir,
            output_dir=output_dir,
            config=cfg,
        )
    except Exception as exc:
        print(f"Normalization failed: {exc}", file=sys.stderr)
        raise

    print("\nNormalization Complete:")
    print("-" * 75)
    print(f"{'Table':<25} {'Status':<12} {'Read':<10} {'Dedup':<8} {'Output':<10}")
    print("-" * 75)
    for name, stats in sorted(reporter.tables.items()):
        print(
            f"{name:<25} {stats.status:<12} {stats.rows_read:<10} "
            f"{stats.duplicates_removed:<8} {stats.rows_output:<10}"
        )
    print("-" * 75)
    print(f"Quality report and id_map.csv written to: {output_dir}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
