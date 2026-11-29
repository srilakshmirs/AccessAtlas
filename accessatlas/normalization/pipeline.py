"""Pipeline orchestrator for data normalization, validation, and unification.

Coordinates dataset-specific loaders, executes normalization rules, validates against
canonical schemas, outputs quality reports, and unifies normalized datasets into a
single canonical corpus.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pandas as pd

from accessatlas.ingestion.schemas import SCHEMAS
from accessatlas.normalization.common import load_normalization_config
from accessatlas.normalization.dataset_c import normalize_dataset_c
from accessatlas.normalization.reporter import QualityReporter

logger = logging.getLogger(__name__)

# Canonical list of all 23 AccessAtlas tables
ALL_TABLES: list[str] = list(SCHEMAS.keys())


def normalize_dataset(
    dataset: str,
    input_dir: Path | str,
    output_dir: Path | str,
    config: dict[str, Any] | None = None,
) -> QualityReporter:
    """Normalize a raw dataset by name.

    Parameters
    ----------
    dataset : str
        Dataset identifier (e.g. 'c', 'dataset_c', 'a', 'dataset_a').
    input_dir : Path or str
        Path to raw dataset folder.
    output_dir : Path or str
        Destination directory for canonical Parquet tables and quality reports.
    config : dict, optional
        Loaded configuration dictionary.

    Returns
    -------
    QualityReporter
        Reporter containing execution metrics and quality statistics.
    """
    cfg = config or load_normalization_config()
    ds_key = dataset.lower().strip()

    if ds_key in ("c", "dataset_c"):
        logger.info("Running normalization pipeline for Dataset C...")
        return normalize_dataset_c(input_dir, output_dir, config=cfg)
    elif ds_key in ("a", "dataset_a"):
        raise NotImplementedError("Dataset A normalizer will be implemented in Step 3.")
    else:
        raise ValueError(f"Unknown dataset '{dataset}'. Supported datasets: 'c', 'a'.")


def _find_parquet_file(base_dir: Path, table_name: str) -> Path | None:
    """Find a parquet file for table_name under base_dir (flat or structured)."""
    flat = base_dir / f"{table_name}.parquet"
    if flat.is_file():
        return flat
    if table_name == "Audit_Events":
        p = base_dir / "events" / f"{table_name}.parquet"
        if p.is_file():
            return p
    else:
        p = base_dir / "core" / f"{table_name}.parquet"
        if p.is_file():
            return p
    matches = list(base_dir.rglob(f"{table_name}.parquet"))
    if matches:
        return matches[0]
    return None


def _prefix_series(series: pd.Series, prefix: str) -> pd.Series:
    """Prefix non-null, non-empty string values with prefix if not already prefixed."""

    def _apply(val: Any) -> Any:
        if pd.isna(val) or val is None:
            return val
        s = str(val).strip()
        if not s or s.startswith(prefix):
            return val
        return f"{prefix}{s}"

    return series.apply(_apply)


def _namespace_table(
    table_name: str,
    df: pd.DataFrame,
    prefix: str,
    ad_users_df: pd.DataFrame | None = None,
) -> pd.DataFrame:
    """Apply source-specific namespace prefix (e.g. DS1_, DSC_) to primary and foreign keys."""
    df = df.copy()

    if table_name == "HR_Records":
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)
        if "manager_id" in df.columns:
            df["manager_id"] = _prefix_series(df["manager_id"], prefix)

    elif table_name == "HR_RoleChanges":
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)

    elif table_name == "HR_Offboarding":
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)
        if "ticket_id" in df.columns:
            df["ticket_id"] = _prefix_series(df["ticket_id"], prefix)

    elif table_name == "AD_Users":
        if "account_id" in df.columns:
            df["account_id"] = _prefix_series(df["account_id"], prefix)
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)

    elif table_name == "AD_Groups":
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)

    elif table_name == "AD_GroupMembership":
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)
        if "member" in df.columns:
            sam_to_acc: dict[str, str] = {}
            if ad_users_df is not None and "sam_account_name" in ad_users_df.columns:
                sam_to_acc = dict(
                    zip(
                        ad_users_df["sam_account_name"].astype(str),
                        ad_users_df["account_id"].astype(str),
                    )
                )

            def _member_pref(row: pd.Series) -> Any:
                m_type = str(row.get("member_type", "user"))
                val = row["member"]
                if pd.isna(val) or val is None:
                    return val
                s = str(val).strip()
                if not s or s.startswith(prefix):
                    return val
                if m_type == "group":
                    return f"{prefix}{s}"
                # m_type == "user"
                if s in sam_to_acc:
                    target_acc = sam_to_acc[s]
                    if not target_acc.startswith(prefix):
                        return f"{prefix}{target_acc}"
                    return target_acc
                return f"{prefix}{s}"

            df["member"] = df.apply(_member_pref, axis=1)

    elif table_name == "AWS_Users":
        if "user_id" in df.columns:
            df["user_id"] = _prefix_series(df["user_id"], prefix)
        if "tag_employee_id" in df.columns:
            df["tag_employee_id"] = _prefix_series(df["tag_employee_id"], prefix)

    elif table_name == "AWS_Groups":
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)
        if "attached_policies" in df.columns:

            def _pref_policies(val: Any) -> Any:
                if pd.isna(val) or val is None:
                    return val
                s = str(val).strip()
                if not s:
                    return val
                policies = [p.strip() for p in s.split("|") if p.strip()]
                prefixed = [f"{prefix}{p}" if not p.startswith(prefix) else p for p in policies]
                return "|".join(prefixed)

            df["attached_policies"] = df["attached_policies"].apply(_pref_policies)

    elif table_name == "AWS_Policies":
        if "policy_name" in df.columns:
            df["policy_name"] = _prefix_series(df["policy_name"], prefix)

    elif table_name == "AWS_UserGroups":
        if "user_id" in df.columns:
            df["user_id"] = _prefix_series(df["user_id"], prefix)
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)

    elif table_name == "AWS_PolicyAttach":
        if "principal_id" in df.columns:
            df["principal_id"] = _prefix_series(df["principal_id"], prefix)
        if "policy_name" in df.columns:
            df["policy_name"] = _prefix_series(df["policy_name"], prefix)

    elif table_name == "Okta_Users":
        if "okta_id" in df.columns:
            df["okta_id"] = _prefix_series(df["okta_id"], prefix)
        if "employee_number" in df.columns:
            df["employee_number"] = _prefix_series(df["employee_number"], prefix)

    elif table_name == "Okta_Groups":
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)

    elif table_name == "Okta_GroupMembership":
        if "okta_id" in df.columns:
            df["okta_id"] = _prefix_series(df["okta_id"], prefix)
        if "group_name" in df.columns:
            df["group_name"] = _prefix_series(df["group_name"], prefix)

    elif table_name == "Okta_AdminRoles":
        if "okta_id" in df.columns:
            df["okta_id"] = _prefix_series(df["okta_id"], prefix)

    elif table_name == "Okta_Apps":
        if "okta_id" in df.columns:
            df["okta_id"] = _prefix_series(df["okta_id"], prefix)

    elif table_name == "Okta_AWS_Federation":
        if "okta_group" in df.columns:
            df["okta_group"] = _prefix_series(df["okta_group"], prefix)
        if "aws_role" in df.columns:
            df["aws_role"] = _prefix_series(df["aws_role"], prefix)

    elif table_name == "API_Tokens":
        if "token_id" in df.columns:
            df["token_id"] = _prefix_series(df["token_id"], prefix)
        if "account_id" in df.columns:
            df["account_id"] = _prefix_series(df["account_id"], prefix)

    elif table_name == "Exceptions":
        if "exception_id" in df.columns:
            df["exception_id"] = _prefix_series(df["exception_id"], prefix)
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)
        if "ticket_id" in df.columns:
            df["ticket_id"] = _prefix_series(df["ticket_id"], prefix)

    elif table_name == "OnCall_Roster":
        if "employee_id" in df.columns:
            df["employee_id"] = _prefix_series(df["employee_id"], prefix)

    elif table_name == "Scheduled_Jobs":
        if "service_account_id" in df.columns:
            df["service_account_id"] = _prefix_series(df["service_account_id"], prefix)
        if "owner_employee_id" in df.columns:
            df["owner_employee_id"] = _prefix_series(df["owner_employee_id"], prefix)

    elif table_name == "Audit_Events":
        if "event_id" in df.columns:
            df["event_id"] = _prefix_series(df["event_id"], prefix)
        if "account_id" in df.columns:
            df["account_id"] = _prefix_series(df["account_id"], prefix)

    return df


def merge_normalized_datasets(
    baseline_dir: Path | str = "data/processed",
    dataset_c_dir: Path | str = "data/normalized/dataset_c",
    output_dir: Path | str = "data/normalized/unified",
    config: dict[str, Any] | None = None,
    validate: bool = True,
) -> dict[str, pd.DataFrame]:
    """Merge normalized Baseline and Dataset C into a single canonical unified dataset.

    Namespaces all source-specific primary/foreign keys and group names (DS1_ for
    Baseline, DSC_ for Dataset C) across every table so employee IDs, account IDs,
    and group memberships never collide across sources. Deduplicates shared reference
    rows in Tier_Mapping.

    Validates all 23 merged tables against Pandera SCHEMAS and writes them as Parquet
    files to output_dir.

    Parameters
    ----------
    baseline_dir : Path or str
        Path to processed/normalized Baseline dataset directory.
    dataset_c_dir : Path or str
        Path to normalized Dataset C directory.
    output_dir : Path or str
        Destination directory where merged <Table>.parquet files are written.
    config : dict, optional
        Loaded configuration dictionary.
    validate : bool, default True
        Whether to validate each merged table against Pandera schema.

    Returns
    -------
    dict[str, pd.DataFrame]
        Dictionary mapping table_name -> merged DataFrame for all 23 tables.
    """
    base_p = Path(baseline_dir)
    c_p = Path(dataset_c_dir)
    out_p = Path(output_dir)
    out_p.mkdir(parents=True, exist_ok=True)

    # 1. Preload AD_Users to assist with AD_GroupMembership sam_account_name resolution
    ad_users_f1 = _find_parquet_file(base_p, "AD_Users")
    ad_users_fc = _find_parquet_file(c_p, "AD_Users")
    ad_users_1 = pd.read_parquet(ad_users_f1) if ad_users_f1 else None
    ad_users_c = pd.read_parquet(ad_users_fc) if ad_users_fc else None

    merged_tables: dict[str, pd.DataFrame] = {}

    for table_name in ALL_TABLES:
        f1 = _find_parquet_file(base_p, table_name)
        fc = _find_parquet_file(c_p, table_name)

        if f1 is None and fc is None:
            raise FileNotFoundError(
                f"Table '{table_name}.parquet' not found in either '{base_p}' or '{c_p}'."
            )

        df1 = pd.read_parquet(f1) if f1 else pd.DataFrame()
        dfc = pd.read_parquet(fc) if fc else pd.DataFrame()

        if table_name == "Tier_Mapping":
            # Tier_Mapping is a shared reference table: deduplicate by platform + role_or_group
            merged = pd.concat([df1, dfc], ignore_index=True)
            if "platform" in merged.columns and "role_or_group" in merged.columns:
                merged = merged.drop_duplicates(subset=["platform", "role_or_group"], keep="first")
        else:
            ns_1 = (
                _namespace_table(table_name, df1, "DS1_", ad_users_df=ad_users_1)
                if not df1.empty
                else df1
            )
            ns_c = (
                _namespace_table(table_name, dfc, "DSC_", ad_users_df=ad_users_c)
                if not dfc.empty
                else dfc
            )
            merged = pd.concat([ns_1, ns_c], ignore_index=True)

        # Validate schema and align types if requested
        if validate and table_name in SCHEMAS and not merged.empty:
            schema = SCHEMAS[table_name]
            for col_name, col_schema in schema.columns.items():
                if col_name in merged.columns:
                    if str(col_schema.dtype) == "boolean":
                        merged[col_name] = merged[col_name].astype("boolean")
                    elif "datetime64" in str(col_schema.dtype):
                        merged[col_name] = pd.to_datetime(merged[col_name])
            try:
                merged = schema.validate(merged, lazy=True)
            except Exception as exc:
                raise ValueError(
                    f"Pandera validation failed for merged table '{table_name}': {exc}"
                ) from exc

        out_file = out_p / f"{table_name}.parquet"
        merged.to_parquet(out_file, index=False)
        merged_tables[table_name] = merged
        logger.info(
            "Unified table %s: %d rows written to %s",
            table_name,
            len(merged),
            out_file,
        )

    return merged_tables
