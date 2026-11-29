"""Integration and unit tests for dataset unification (merge_normalized_datasets).

Verifies:
  - All 23 canonical tables are produced and validated against Pandera SCHEMAS
  - Zero ID collisions across primary keys (employee_id, account_id, user_id, okta_id, event_id, token_id, exception_id)
  - Full referential integrity for prefixed foreign keys
  - Proper namespacing (DS1_ for Baseline, DSC_ for Dataset C)
  - Deduplication of shared reference rows in Tier_Mapping
  - scripts/normalize_data.py --merge CLI execution
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pandas as pd
import pytest

from accessatlas.ingestion.schemas import SCHEMAS
from accessatlas.normalization.dataset_c import normalize_dataset_c
from accessatlas.normalization.pipeline import ALL_TABLES, merge_normalized_datasets

FIXTURES_BASELINE = Path(__file__).resolve().parents[1] / "fixtures"
FIXTURES_DATASET_C = (
    Path(__file__).resolve().parents[1] / "fixtures" / "normalization" / "dataset_c"
)


@pytest.fixture(scope="module")
def unified_data(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Normalize miniature Dataset C fixtures and merge with Baseline fixtures once."""
    c_out = tmp_path_factory.mktemp("c_normalized")
    normalize_dataset_c(FIXTURES_DATASET_C, c_out)

    unified_out = tmp_path_factory.mktemp("unified")
    tables = merge_normalized_datasets(
        baseline_dir=FIXTURES_BASELINE,
        dataset_c_dir=c_out,
        output_dir=unified_out,
        validate=True,
    )

    return {
        "tables": tables,
        "output_dir": unified_out,
        "c_dir": c_out,
    }


def test_merge_produces_all_23_tables(unified_data: dict):
    """merge_normalized_datasets must return and persist all 23 Parquet tables."""
    tables = unified_data["tables"]
    out_dir: Path = unified_data["output_dir"]

    assert len(tables) == 23
    assert set(tables.keys()) == set(ALL_TABLES)

    for table_name in ALL_TABLES:
        file_path = out_dir / f"{table_name}.parquet"
        assert file_path.is_file(), f"Missing Parquet file on disk: {file_path}"
        persisted_df = pd.read_parquet(file_path)
        assert len(persisted_df) == len(tables[table_name])


def test_all_tables_pass_pandera_validation(unified_data: dict):
    """Every unified table must strictly adhere to its Pandera schema."""
    tables = unified_data["tables"]
    for name, df in tables.items():
        schema = SCHEMAS[name]
        validated_df = schema.validate(df, lazy=True)
        assert len(validated_df) == len(df)


def test_zero_id_collisions_employee_id(unified_data: dict):
    """HR_Records.employee_id must have zero duplicate keys and carry DS1_/DSC_ prefixes."""
    hr_df = unified_data["tables"]["HR_Records"]
    emp_ids = hr_df["employee_id"].astype(str)

    assert emp_ids.nunique() == len(emp_ids), "Duplicate employee_id found in unified HR_Records!"
    assert all(eid.startswith("DS1_") or eid.startswith("DSC_") for eid in emp_ids), (
        "All employee IDs must be prefixed with DS1_ or DSC_!"
    )


def test_zero_id_collisions_ad_account_id(unified_data: dict):
    """AD_Users.account_id must have zero duplicates and carry DS1_/DSC_ prefixes."""
    ad_df = unified_data["tables"]["AD_Users"]
    acc_ids = ad_df["account_id"].astype(str)

    assert acc_ids.nunique() == len(acc_ids), "Duplicate account_id found in unified AD_Users!"
    assert all(aid.startswith("DS1_") or aid.startswith("DSC_") for aid in acc_ids)


def test_zero_id_collisions_aws_user_id(unified_data: dict):
    """AWS_Users.user_id must have zero duplicates and carry DS1_/DSC_ prefixes."""
    aws_df = unified_data["tables"]["AWS_Users"]
    user_ids = aws_df["user_id"].astype(str)

    assert user_ids.nunique() == len(user_ids), "Duplicate user_id found in unified AWS_Users!"
    assert all(uid.startswith("DS1_") or uid.startswith("DSC_") for uid in user_ids)


def test_zero_id_collisions_okta_id(unified_data: dict):
    """Okta_Users.okta_id must have zero duplicates and carry DS1_/DSC_ prefixes."""
    okta_df = unified_data["tables"]["Okta_Users"]
    okta_ids = okta_df["okta_id"].astype(str)

    assert okta_ids.nunique() == len(okta_ids), "Duplicate okta_id found in unified Okta_Users!"
    assert all(oid.startswith("DS1_") or oid.startswith("DSC_") for oid in okta_ids)


def test_zero_id_collisions_event_and_token_ids(unified_data: dict):
    """Audit_Events.event_id and API_Tokens.token_id must never collide."""
    evt_df = unified_data["tables"]["Audit_Events"]
    tok_df = unified_data["tables"]["API_Tokens"]

    evt_ids = evt_df["event_id"].astype(str)
    assert evt_ids.nunique() == len(evt_ids)

    tok_ids = tok_df["token_id"].astype(str)
    assert tok_ids.nunique() == len(tok_ids)


def test_referential_integrity_hr_foreign_keys(unified_data: dict):
    """All foreign keys referencing employee_id must resolve to HR_Records."""
    tables = unified_data["tables"]
    valid_emp_ids = set(tables["HR_Records"]["employee_id"].dropna().astype(str))

    # AD_Users employee_id
    ad_emps = tables["AD_Users"]["employee_id"].dropna().astype(str)
    assert set(ad_emps).issubset(valid_emp_ids)

    # AWS_Users tag_employee_id
    aws_emps = tables["AWS_Users"]["tag_employee_id"].dropna().astype(str)
    assert set(aws_emps).issubset(valid_emp_ids)

    # Okta_Users employee_number
    okta_emps = tables["Okta_Users"]["employee_number"].dropna().astype(str)
    assert set(okta_emps).issubset(valid_emp_ids)

    # HR_RoleChanges employee_id
    rc_emps = tables["HR_RoleChanges"]["employee_id"].dropna().astype(str)
    assert set(rc_emps).issubset(valid_emp_ids)

    # HR_Offboarding employee_id
    off_emps = tables["HR_Offboarding"]["employee_id"].dropna().astype(str)
    assert set(off_emps).issubset(valid_emp_ids)

    # Exceptions employee_id
    exc_emps = tables["Exceptions"]["employee_id"].dropna().astype(str)
    assert set(exc_emps).issubset(valid_emp_ids)

    # OnCall_Roster employee_id
    oncall_emps = tables["OnCall_Roster"]["employee_id"].dropna().astype(str)
    assert set(oncall_emps).issubset(valid_emp_ids)


def test_referential_integrity_ad_groups_and_members(unified_data: dict):
    """AD_GroupMembership group names and members must reference valid entities."""
    tables = unified_data["tables"]
    ad_groups = set(tables["AD_Groups"]["group_name"].dropna().astype(str))
    ad_users = set(tables["AD_Users"]["account_id"].dropna().astype(str))

    mem_df = tables["AD_GroupMembership"]
    # Group names must be valid AD groups
    assert set(mem_df["group_name"].astype(str)).issubset(ad_groups)

    # Nested group members must be valid AD groups
    nested_groups = mem_df[mem_df["member_type"] == "group"]["member"].astype(str)
    assert set(nested_groups).issubset(ad_groups)

    # User members must be valid AD account IDs
    user_mems = mem_df[mem_df["member_type"] == "user"]["member"].astype(str)
    assert set(user_mems).issubset(ad_users)


def test_referential_integrity_aws_groups_and_policies(unified_data: dict):
    """AWS_UserGroups and AWS_PolicyAttach must reference valid users, groups, and policies."""
    tables = unified_data["tables"]
    aws_users = set(tables["AWS_Users"]["user_id"].dropna().astype(str))
    aws_groups = set(tables["AWS_Groups"]["group_name"].dropna().astype(str))
    aws_policies = set(tables["AWS_Policies"]["policy_name"].dropna().astype(str))

    # User groups
    ug_df = tables["AWS_UserGroups"]
    assert set(ug_df["user_id"].astype(str)).issubset(aws_users)
    assert set(ug_df["group_name"].astype(str)).issubset(aws_groups)

    # Policy attachments
    pa_df = tables["AWS_PolicyAttach"]
    assert set(pa_df["policy_name"].astype(str)).issubset(aws_policies)


def test_referential_integrity_okta_groups_and_membership(unified_data: dict):
    """Okta_GroupMembership and Okta_AWS_Federation must reference valid Okta entities."""
    tables = unified_data["tables"]
    okta_users = set(tables["Okta_Users"]["okta_id"].dropna().astype(str))
    okta_groups = set(tables["Okta_Groups"]["group_name"].dropna().astype(str))

    gm_df = tables["Okta_GroupMembership"]
    assert set(gm_df["okta_id"].astype(str)).issubset(okta_users)
    assert set(gm_df["group_name"].astype(str)).issubset(okta_groups)

    fed_df = tables["Okta_AWS_Federation"]
    assert set(fed_df["okta_group"].astype(str)).issubset(okta_groups)


def test_tier_mapping_deduplication(unified_data: dict):
    """Tier_Mapping must deduplicate shared reference rows without name prefixing."""
    tm_df = unified_data["tables"]["Tier_Mapping"]
    pairs = list(zip(tm_df["platform"], tm_df["role_or_group"]))

    assert len(pairs) == len(set(pairs)), (
        "Duplicate (platform, role_or_group) found in Tier_Mapping!"
    )
    # Shared reference table must not be prefixed with DS1_ or DSC_
    for role_name in tm_df["role_or_group"]:
        assert not role_name.startswith("DS1_")
        assert not role_name.startswith("DSC_")


def test_missing_table_raises_filenotfound(tmp_path: Path):
    """Missing a canonical table in both directories must raise FileNotFoundError."""
    empty1 = tmp_path / "empty1"
    empty2 = tmp_path / "empty2"
    empty1.mkdir()
    empty2.mkdir()

    with pytest.raises(FileNotFoundError, match="not found in either"):
        merge_normalized_datasets(empty1, empty2, tmp_path / "out")


def test_cli_merge_flag(tmp_path: Path):
    """Executing python scripts/normalize_data.py --merge must exit with code 0."""
    out_dir = tmp_path / "cli_unified"
    cmd = [
        sys.executable,
        "scripts/normalize_data.py",
        "--merge",
        "--baseline-dir",
        str(FIXTURES_BASELINE),
        "--dataset-c-dir",
        str(FIXTURES_BASELINE),  # using baseline fixtures as dummy second dir
        "--output",
        str(out_dir),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    assert res.returncode == 0, f"CLI command failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "Dataset Unification Complete" in res.stdout
    assert (out_dir / "HR_Records.parquet").is_file()
