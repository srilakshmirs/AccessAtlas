"""FastAPI application for AccessAtlas IAM Security Intelligence and Findings API."""

from __future__ import annotations

import logging
import math
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware

from accessatlas.api.schemas import (
    DatasetInfo,
    EvaluationResponse,
    FindingExplainResponse,
    HealthResponse,
    IdentityDetail,
    IdentityItem,
    PaginatedResponse,
    ScenarioMetricItem,
    TrapMetricItem,
)
from accessatlas.graph import build_privilege_graph, compute_identity_privileges
from accessatlas.ingestion.loader import load_table
from accessatlas.llm import explain_finding
from accessatlas.ml import BehavioralAnomalyDetector, extract_behavioral_features
from accessatlas.resolution import resolve_identities
from accessatlas.rules.detectors import evaluate_all_rules
from accessatlas.rules.models import Finding
from accessatlas.rules.suppression import SuppressionEngine
from accessatlas.utils import load_config

logger = logging.getLogger(__name__)

# Dataset ids exposed through the ``dataset`` query parameter.
DEFAULT_DATASET_ID = "baseline"
DATASET_C_ID = "dataset_c"
UNIFIED_ID = "unified"

# Baseline is read through the loader's default layout (data/processed/core, .../events).
BASELINE_GT_DIR = Path("data/processed/gt")
# Normalized Dataset C is a flat folder of <Table>.parquet files, loaded via fixture_dir.
DATASET_C_DIR = Path("data/normalized/dataset_c")
# Normalized Unified corpus merges Baseline and Dataset C into flat <Table>.parquet files.
UNIFIED_DIR = Path("data/normalized/unified")


class AppState:
    """Holds the in-memory indexed models and findings of one dataset, loaded once at startup."""

    def __init__(
        self,
        dataset_id: str = DEFAULT_DATASET_ID,
        name: str = "Baseline",
        data_dir: Path | None = None,
        ground_truth_dir: Path | None = None,
    ) -> None:
        self.dataset_id = dataset_id
        self.name = name
        # Folder of <Table>.parquet files; None means the loader's default processed layout.
        self.data_dir = data_dir
        # Folder of ground-truth label files; None means the dataset has no labels.
        self.ground_truth_dir = ground_truth_dir
        self.config: dict[str, Any] = {}
        self.snapshot_date: str = "2026-10-12"
        self.resolved_df: pd.DataFrame = pd.DataFrame()
        self.unresolved_df: pd.DataFrame = pd.DataFrame()
        self.privilege_df: pd.DataFrame = pd.DataFrame()
        self.findings: list[Finding] = []
        self.findings_by_id: dict[str, Finding] = {}
        self.findings_by_identity: dict[str, list[Finding]] = {}
        self.identities_by_id: dict[str, dict[str, Any]] = {}
        self.is_loaded: bool = False

    @property
    def evaluation_available(self) -> bool:
        """True when ground-truth label files exist for this dataset."""
        from accessatlas.evaluation.scenario_metrics import ground_truth_available

        return ground_truth_available(self.ground_truth_dir)

    def load(
        self,
        config: dict[str, Any] | None = None,
        fixture_dir: Path | None = None,
    ) -> None:
        """Load data and compute identity resolutions, privilege graph, and findings.

        ``fixture_dir`` overrides the dataset's own ``data_dir`` when given.
        """
        if self.is_loaded:
            return

        fixture_dir = fixture_dir if fixture_dir is not None else self.data_dir
        cfg = config or load_config()
        self.config = cfg
        self.snapshot_date = str(cfg.get("snapshot_date", "2026-10-12"))

        logger.info(
            "Initializing AccessAtlas API state for dataset '%s' (fixture_dir=%s)...",
            self.dataset_id,
            fixture_dir,
        )

        # 1. Load core tables
        hr = load_table("HR_Records", config=cfg, fixture_dir=fixture_dir)
        hr_off = load_table("HR_Offboarding", config=cfg, fixture_dir=fixture_dir)
        role_changes = load_table("HR_RoleChanges", config=cfg, fixture_dir=fixture_dir)
        ad = load_table("AD_Users", config=cfg, fixture_dir=fixture_dir)
        aws = load_table("AWS_Users", config=cfg, fixture_dir=fixture_dir)
        okta = load_table("Okta_Users", config=cfg, fixture_dir=fixture_dir)
        exc = load_table("Exceptions", config=cfg, fixture_dir=fixture_dir)
        oncall = load_table("OnCall_Roster", config=cfg, fixture_dir=fixture_dir)
        jobs = load_table("Scheduled_Jobs", config=cfg, fixture_dir=fixture_dir)
        tokens = load_table("API_Tokens", config=cfg, fixture_dir=fixture_dir)
        tier_map = load_table("Tier_Mapping", config=cfg, fixture_dir=fixture_dir)

        # Load events table
        audit = load_table("Audit_Events", config=cfg, validate=False, fixture_dir=fixture_dir)

        # 2. Resolve identities (M2)
        res = resolve_identities(hr, ad, aws, okta)
        self.resolved_df = res.resolved_identities
        self.unresolved_df = res.unresolved_accounts

        # 3. Privilege graph (M3)
        graph = build_privilege_graph(
            ad_groups_df=load_table("AD_Groups", config=cfg, fixture_dir=fixture_dir),
            ad_membership_df=load_table("AD_GroupMembership", config=cfg, fixture_dir=fixture_dir),
            aws_groups_df=load_table("AWS_Groups", config=cfg, fixture_dir=fixture_dir),
            aws_policies_df=load_table("AWS_Policies", config=cfg, fixture_dir=fixture_dir),
            aws_user_groups_df=load_table("AWS_UserGroups", config=cfg, fixture_dir=fixture_dir),
            aws_policy_attach_df=load_table(
                "AWS_PolicyAttach", config=cfg, fixture_dir=fixture_dir
            ),
            okta_admin_roles_df=load_table("Okta_AdminRoles", config=cfg, fixture_dir=fixture_dir),
            okta_group_membership_df=load_table(
                "Okta_GroupMembership", config=cfg, fixture_dir=fixture_dir
            ),
            okta_aws_federation_df=load_table(
                "Okta_AWS_Federation", config=cfg, fixture_dir=fixture_dir
            ),
            tier_mapping_df=tier_map,
            ad_users_df=ad,
            aws_users_df=aws,
            okta_users_df=okta,
        )
        self.privilege_df = compute_identity_privileges(graph, self.resolved_df)

        # 4. Rules & Findings (M4)
        self.findings = evaluate_all_rules(
            hr_df=hr,
            hr_offboarding_df=hr_off,
            ad_users_df=ad,
            aws_users_df=aws,
            okta_users_df=okta,
            resolved_identities=self.resolved_df,
            unresolved_accounts=self.unresolved_df,
            privilege_df=self.privilege_df,
            audit_events_df=audit,
            exceptions_df=exc,
            oncall_df=oncall,
            scheduled_jobs_df=jobs,
            role_changes_df=role_changes,
            tokens_df=tokens,
            config=cfg,
        )

        # 5. Behavioral Anomaly Detection (M5 ML)
        try:
            ad_mem = load_table("AD_GroupMembership", config=cfg, fixture_dir=fixture_dir)
            aws_ug = load_table("AWS_UserGroups", config=cfg, fixture_dir=fixture_dir)
            okta_mem = load_table("Okta_GroupMembership", config=cfg, fixture_dir=fixture_dir)
            feat_df, peer_med, peer_std = extract_behavioral_features(
                audit_events_df=audit,
                resolved_identities=self.resolved_df,
                privilege_df=self.privilege_df,
                snapshot_date=self.snapshot_date,
                tokens_df=tokens,
                role_changes_df=role_changes,
                ad_membership_df=ad_mem,
                aws_user_groups_df=aws_ug,
                okta_group_membership_df=okta_mem,
                hr_records_df=hr,
            )
            detector = BehavioralAnomalyDetector()
            detector.fit(feat_df)
            scored_df = detector.score(feat_df)
            supp_engine = SuppressionEngine(
                snapshot_date=self.snapshot_date,
                exceptions_df=exc,
                oncall_df=oncall,
                scheduled_jobs_df=jobs,
                hr_df=hr,
                role_changes_df=role_changes,
                tokens_df=tokens,
            )
            ml_findings = detector.generate_findings(
                scored_df=scored_df,
                peer_medians=peer_med,
                peer_stds=peer_std,
                resolved_identities=self.resolved_df,
                suppression_engine=supp_engine,
            )
            self.findings.extend(ml_findings)
        except Exception as ml_exc:
            logger.warning(
                "ML feature extraction / anomaly detection could not be initialized: %s",
                ml_exc,
            )

        # Index findings by id and by identity_id
        self.findings_by_id = {f.finding_id: f for f in self.findings}
        self.findings_by_identity = {}
        for f in self.findings:
            self.findings_by_identity.setdefault(f.identity_id, []).append(f)

        # Index combined identities for fast retrieval
        priv_lookup = {str(row["identity_id"]): row for _, row in self.privilege_df.iterrows()}
        self.identities_by_id = {}

        for _, row in self.resolved_df.iterrows():
            iid = str(row["identity_id"])
            p_row = priv_lookup.get(iid)

            ad_acc = row.get("ad_account_id")
            aws_acc = row.get("aws_user_id")
            okta_acc = row.get("okta_id")

            self.identities_by_id[iid] = {
                "identity_id": iid,
                "identity_kind": str(row.get("identity_kind", "human")),
                "ad_account_id": str(ad_acc) if pd.notna(ad_acc) and ad_acc else None,
                "aws_user_id": str(aws_acc) if pd.notna(aws_acc) and aws_acc else None,
                "okta_id": str(okta_acc) if pd.notna(okta_acc) and okta_acc else None,
                "overall_effective_tier": int(p_row["overall_effective_tier"])
                if p_row is not None
                else None,
                "ad_effective_tier": int(p_row["ad_effective_tier"]) if p_row is not None else None,
                "aws_effective_tier": int(p_row["aws_effective_tier"])
                if p_row is not None
                else None,
                "okta_tier": int(p_row["okta_tier"]) if p_row is not None else None,
                "overall_grant_path": str(p_row.get("overall_grant_path", ""))
                if p_row is not None
                else None,
                "hidden_escalation": bool(p_row.get("hidden_escalation", False))
                if p_row is not None
                else False,
            }

        self.is_loaded = True
        logger.info(
            "AccessAtlas API initialized dataset '%s': %d identities, %d findings",
            self.dataset_id,
            len(self.identities_by_id),
            len(self.findings),
        )


class DatasetRegistry:
    """Maps dataset ids to their AppState. Replaces the former single global state."""

    def __init__(self) -> None:
        self._states: dict[str, AppState] = {}

    def register(self, state: AppState) -> AppState:
        """Add (or replace) the state served under ``state.dataset_id``."""
        self._states[state.dataset_id] = state
        return state

    def get(self, dataset_id: str) -> AppState | None:
        """Return the state for a dataset id, or None if it is not registered."""
        return self._states.get(dataset_id)

    def states(self) -> list[AppState]:
        """All registered datasets, in registration order."""
        return list(self._states.values())

    def clear(self) -> None:
        """Remove every registered dataset (used by tests)."""
        self._states.clear()

    def __contains__(self, dataset_id: object) -> bool:
        return dataset_id in self._states

    def load_all(self, config: dict[str, Any] | None = None) -> None:
        """Load every registered dataset. One failing dataset never blocks the others."""
        for state in self.states():
            try:
                state.load(config=config)
            except Exception as exc:
                logger.warning(
                    "Could not auto-load dataset '%s' on startup (%s). "
                    "State can be set via fixtures.",
                    state.dataset_id,
                    exc,
                )


registry = DatasetRegistry()


def register_default_datasets(
    target: DatasetRegistry | None = None,
    dataset_c_dir: Path = DATASET_C_DIR,
    unified_dir: Path = UNIFIED_DIR,
) -> None:
    """Register "unified" (if on disk), "baseline" (always), and "dataset_c" (if on disk).

    If "unified" is present, it is registered first and becomes the default active dataset.
    Datasets that are already registered are left untouched, so calling this twice
    (or after a test pre-populated the registry) never discards a loaded state.
    """
    reg = registry if target is None else target

    if UNIFIED_ID not in reg:
        if unified_dir.is_dir() and (unified_dir / "HR_Records.parquet").is_file():
            reg.register(
                AppState(
                    dataset_id=UNIFIED_ID,
                    name="Unified (All Datasets)",
                    data_dir=unified_dir,
                    ground_truth_dir=None,  # no ground-truth labels for Unified corpus
                )
            )
        else:
            logger.info("Unified folder '%s' not found.", unified_dir)

    if DEFAULT_DATASET_ID not in reg:
        reg.register(
            AppState(
                dataset_id=DEFAULT_DATASET_ID,
                name="Baseline",
                data_dir=None,
                ground_truth_dir=BASELINE_GT_DIR,
            )
        )

    if DATASET_C_ID not in reg:
        if dataset_c_dir.is_dir():
            reg.register(
                AppState(
                    dataset_id=DATASET_C_ID,
                    name="Dataset C (normalized)",
                    data_dir=dataset_c_dir,
                    ground_truth_dir=None,  # no ground-truth labels for Dataset C
                )
            )
        else:
            logger.info("Dataset C folder '%s' not found; serving baseline only.", dataset_c_dir)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan event handler: registers datasets, then loads tables and rules once."""
    register_default_datasets()
    registry.load_all()
    yield


def get_default_active_dataset_id() -> str:
    """Return the default active dataset: 'unified' if registered, else 'baseline'."""
    if UNIFIED_ID in registry:
        return UNIFIED_ID
    return DEFAULT_DATASET_ID


def get_dataset_state(
    dataset: str | None = Query(
        None, description="Dataset id to query (see GET /datasets). Defaults to active dataset."
    ),
) -> AppState:
    """Resolve the ``dataset`` query parameter to its AppState, or raise 404."""
    target_id = dataset if dataset is not None else get_default_active_dataset_id()
    state = registry.get(target_id)
    if state is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dataset '{target_id}' not found",
        )
    return state


DatasetState = Annotated[AppState, Depends(get_dataset_state)]


app = FastAPI(
    title="AccessAtlas IAM Security API",
    description="Identity resolution, effective privilege graphs, and explainable security rules API.",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:80",
        "http://127.0.0.1:80",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", response_model=HealthResponse, tags=["System"])
def get_health(state: DatasetState) -> HealthResponse:
    """Return health status, software version, and loaded finding counts for a dataset."""
    return HealthResponse(
        status="healthy",
        version="0.1.0",
        dataset=state.dataset_id,
        identities_count=len(state.identities_by_id),
        findings_count=len(state.findings),
        snapshot_date=state.snapshot_date,
    )


@app.get("/datasets", response_model=list[DatasetInfo], tags=["System"])
def list_datasets() -> list[DatasetInfo]:
    """List the datasets the API can serve, with counts and ground-truth availability."""
    return [
        DatasetInfo(
            id=state.dataset_id,
            name=state.name,
            identities_count=len(state.identities_by_id),
            findings_count=len(state.findings),
            evaluation_available=state.evaluation_available,
        )
        for state in registry.states()
    ]


@app.get("/identities", response_model=PaginatedResponse[IdentityItem], tags=["Identities"])
def list_identities(
    state: DatasetState,
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    size: int = Query(50, ge=1, le=500, description="Items per page"),
    kind: str | None = Query(None, description="Filter by identity kind ('human', 'service')"),
    tier: int | None = Query(
        None, ge=0, le=9, description="Filter by exact overall effective tier"
    ),
    max_tier: int | None = Query(
        None, ge=0, le=9, description="Filter by maximum overall effective tier (<= max_tier)"
    ),
) -> PaginatedResponse[IdentityItem]:
    """List resolved identities with optional tier and kind filters and pagination."""
    items = list(state.identities_by_id.values())

    if kind is not None:
        items = [i for i in items if i["identity_kind"].lower() == kind.lower()]

    if tier is not None:
        items = [i for i in items if i["overall_effective_tier"] == tier]

    if max_tier is not None:
        items = [
            i
            for i in items
            if i["overall_effective_tier"] is not None and i["overall_effective_tier"] <= max_tier
        ]

    total = len(items)
    pages = math.ceil(total / size) if total > 0 else 1
    offset = (page - 1) * size
    page_items = items[offset : offset + size]

    response_items = [
        IdentityItem(
            identity_id=i["identity_id"],
            identity_kind=i["identity_kind"],
            ad_account_id=i["ad_account_id"],
            aws_user_id=i["aws_user_id"],
            okta_id=i["okta_id"],
            overall_effective_tier=i["overall_effective_tier"],
            ad_effective_tier=i["ad_effective_tier"],
            aws_effective_tier=i["aws_effective_tier"],
            okta_tier=i["okta_tier"],
            findings_count=len(state.findings_by_identity.get(i["identity_id"], [])),
        )
        for i in page_items
    ]

    return PaginatedResponse(
        items=response_items,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@app.get("/identities/{id}", response_model=IdentityDetail, tags=["Identities"])
def get_identity(id: str, state: DatasetState) -> IdentityDetail:
    """Retrieve detailed identity attributes, platform account links, and security findings."""
    identity = state.identities_by_id.get(id)
    if not identity:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Identity '{id}' not found",
        )

    findings = state.findings_by_identity.get(id, [])

    return IdentityDetail(
        identity_id=identity["identity_id"],
        identity_kind=identity["identity_kind"],
        ad_account_id=identity["ad_account_id"],
        aws_user_id=identity["aws_user_id"],
        okta_id=identity["okta_id"],
        overall_effective_tier=identity["overall_effective_tier"],
        ad_effective_tier=identity["ad_effective_tier"],
        aws_effective_tier=identity["aws_effective_tier"],
        okta_tier=identity["okta_tier"],
        overall_grant_path=identity["overall_grant_path"],
        hidden_escalation=identity["hidden_escalation"],
        findings_count=len(findings),
        findings=findings,
    )


@app.get("/findings", response_model=PaginatedResponse[Finding], tags=["Findings"])
def list_findings(
    state: DatasetState,
    page: int = Query(1, ge=1, description="Page number (1-indexed)"),
    size: int = Query(50, ge=1, le=500, description="Items per page"),
    rule: str | None = Query(None, description="Filter by detection rule"),
    platform: str | None = Query(
        None, description="Filter by platform involved ('ad', 'aws', 'okta')"
    ),
    severity: str | None = Query(
        None, description="Filter by severity ('critical', 'high', 'medium', 'low')"
    ),
    identity_id: str | None = Query(None, description="Filter by identity identifier"),
) -> PaginatedResponse[Finding]:
    """List explained security findings with multi-dimensional filtering and pagination."""
    findings = state.findings

    if rule:
        findings = [f for f in findings if f.rule.lower() == rule.lower()]

    if platform:
        p_lower = platform.lower()
        findings = [f for f in findings if any(p.lower() == p_lower for p in f.platforms)]

    if severity:
        findings = [f for f in findings if f.severity.lower() == severity.lower()]

    if identity_id:
        findings = [f for f in findings if f.identity_id == identity_id]

    total = len(findings)
    pages = math.ceil(total / size) if total > 0 else 1
    offset = (page - 1) * size
    page_items = findings[offset : offset + size]

    return PaginatedResponse(
        items=page_items,
        total=total,
        page=page,
        size=size,
        pages=pages,
    )


@app.get("/findings/{id}", response_model=Finding, tags=["Findings"])
def get_finding(id: str, state: DatasetState) -> Finding:
    """Retrieve a single finding with full evidence, privilege path, and remediation advice."""
    finding = state.findings_by_id.get(id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{id}' not found",
        )
    return finding


@app.post(
    "/findings/{id}/explain",
    response_model=FindingExplainResponse,
    tags=["Findings"],
)
def explain_finding_endpoint(id: str, state: DatasetState) -> FindingExplainResponse:
    """Generate or retrieve a plain-English explanation for an existing finding using Ollama.

    Returns HTTP 404 if the dataset or the finding is unknown.
    Returns HTTP 200 with available=false if Ollama is offline, unreachable, or times out.
    """
    finding = state.findings_by_id.get(id)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding '{id}' not found",
        )

    res = explain_finding(finding, config=state.config, cache_scope=state.dataset_id)
    return FindingExplainResponse(**res)


@app.get("/evaluation", response_model=EvaluationResponse, tags=["Evaluation"])
def get_evaluation(
    state: DatasetState,
    split: str = Query(
        "train", description="Dataset split to evaluate ('train', 'test', 'holdout')"
    ),
) -> EvaluationResponse:
    """Compute and return scenario-level evaluation metrics.

    Calls evaluation functions in accessatlas.evaluation strictly without loading GT sheets directly.

    Datasets without ground-truth labels (e.g. dataset_c) return HTTP 200 with
    available=false and an explanatory message instead of an error.
    """
    if split not in ("train", "test", "holdout"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid split '{split}'. Choices: 'train', 'test', 'holdout'",
        )

    if not state.evaluation_available:
        return EvaluationResponse(
            dataset=state.dataset_id,
            available=False,
            message=(
                f"Ground-truth evaluation is not available for dataset '{state.name}': "
                "it has no ground-truth labels to score findings against."
            ),
            split=split,
            total_identities=len(state.identities_by_id),
            total_findings=len(state.findings),
        )

    # Call isolated evaluation function
    from accessatlas.evaluation.scenario_metrics import (
        evaluate_scenario_findings,
        load_gt_scenario_data,
    )

    try:
        gt_labels, gt_links = load_gt_scenario_data(state.ground_truth_dir)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Ground truth evaluation data unavailable: {exc}",
        )

    report = evaluate_scenario_findings(state.findings, gt_labels, gt_links, split=split)

    scenario_items = {
        k: ScenarioMetricItem(
            scenario=v.scenario,
            covered=v.covered,
            tp=v.tp,
            fp=v.fp,
            fn=v.fn,
            precision=v.precision,
            recall=v.recall,
            f1=v.f1,
            notes=v.notes,
        )
        for k, v in report.scenarios.items()
    }

    trap_items = {
        k: TrapMetricItem(
            scenario=v.scenario,
            total_traps=v.total_traps,
            flagged_traps=v.flagged_traps,
            false_alarm_rate=v.false_alarm_rate,
            has_firing_rule=v.has_firing_rule,
            notes=v.notes,
        )
        for k, v in report.traps.items()
    }

    # Compute ML comparison benchmarks
    ml_comp_dict: dict[str, Any] | None = None
    try:
        from accessatlas.evaluation.ml_metrics import evaluate_ml_pipeline

        ml_report = evaluate_ml_pipeline(split=split, config=state.config)
        ml_comp_dict = {
            "ml_alerts_after_suppression": ml_report.ml_alerts_after_suppression,
            "ml_real_anomalies_flagged": ml_report.ml_real_anomalies_flagged,
            "ml_normal_flagged": ml_report.ml_normal_flagged,
            "ml_trap_flagged": ml_report.ml_trap_flagged,
            "ml_precision": ml_report.ml_precision,
            "ml_real_anomalies_suppressed": ml_report.ml_real_anomalies_suppressed,
            "ml_suppressed_identities": ml_report.ml_suppressed_identities,
            "target_scenarios": [
                {
                    "scenario": s.scenario,
                    "total_in_split": s.total_in_split,
                    "rules_tp": s.rules_tp,
                    "rules_precision": s.rules_precision,
                    "rules_recall": s.rules_recall,
                    "ml_tp": s.ml_tp,
                    "ml_precision": s.ml_precision,
                    "ml_recall": s.ml_recall,
                    "combined_tp": s.combined_tp,
                    "combined_precision": s.combined_precision,
                    "combined_recall": s.combined_recall,
                    "notes": s.notes,
                }
                for s in ml_report.target_scenarios
            ],
            "normal": {
                "total": ml_report.normal_row.total_normals,
                "rules_flagged": ml_report.normal_row.rules_flagged,
                "rules_far": ml_report.normal_row.rules_far,
                "ml_flagged": ml_report.normal_row.ml_flagged,
                "ml_far": ml_report.normal_row.ml_far,
                "combined_flagged": ml_report.normal_row.combined_flagged,
                "combined_far": ml_report.normal_row.combined_far,
            }
            if ml_report.normal_row
            else None,
            "traps": [
                {
                    "scenario": t.scenario,
                    "total": t.total_traps,
                    "rules_flagged": t.rules_flagged,
                    "rules_far": t.rules_far,
                    "ml_flagged": t.ml_flagged,
                    "ml_far": t.ml_far,
                    "combined_flagged": t.combined_flagged,
                    "combined_far": t.combined_far,
                }
                for t in ml_report.traps
            ],
            "honesty_notes": ml_report.honesty_notes,
        }
    except Exception as ml_err:
        logger.warning("Could not compute ML comparison metrics for %s: %s", split, ml_err)

    return EvaluationResponse(
        dataset=state.dataset_id,
        split=report.split,
        total_identities=report.total_identities,
        total_findings=report.total_findings,
        findings_by_rule=report.findings_by_rule,
        findings_by_severity=report.findings_by_severity,
        scenarios=scenario_items,
        traps=trap_items,
        ml_comparison=ml_comp_dict,
    )
