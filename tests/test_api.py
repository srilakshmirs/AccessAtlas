"""Integration tests for the AccessAtlas FastAPI application using FastAPI's TestClient.

Tests /health, /datasets, /identities, /identities/{id}, /findings, /findings/{id},
/findings/{id}/explain and /evaluation, including the optional ``dataset`` query
parameter, the 404 for unknown datasets, and the "unavailable" evaluation response
for datasets without ground-truth labels.

Two datasets are registered from the committed fixtures:

* ``baseline``  - the fixtures as they are.
* ``dataset_c`` - a copy of the fixtures with an empty API_Tokens table and no ground
  truth, so it visibly differs from baseline (no ``stale_token`` findings).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from unittest.mock import MagicMock, patch

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from accessatlas.api.main import (
    BASELINE_GT_DIR,
    DATASET_C_ID,
    DEFAULT_DATASET_ID,
    UNIFIED_ID,
    AppState,
    DatasetRegistry,
    app,
    register_default_datasets,
    registry,
)
from accessatlas.llm.explain import clear_cache
from accessatlas.utils import load_config

FIXTURES_DIR = Path(__file__).parent / "fixtures"
UNKNOWN_DATASET = "no_such_dataset"


@pytest.fixture(scope="session")
def dataset_c_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A flat copy of the fixture tables with no API tokens and no gt/ folder."""
    dest = tmp_path_factory.mktemp("dataset_c")
    for parquet in FIXTURES_DIR.glob("*.parquet"):
        shutil.copy(parquet, dest / parquet.name)
    tokens = pd.read_parquet(FIXTURES_DIR / "API_Tokens.parquet")
    tokens.iloc[0:0].to_parquet(dest / "API_Tokens.parquet")
    return dest


@pytest.fixture(scope="session")
def api_states(dataset_c_dir: Path) -> tuple[AppState, AppState]:
    """Load the baseline and dataset_c states once for the whole session."""
    cfg = load_config()
    cfg["paths"]["fixtures"] = str(FIXTURES_DIR)

    baseline = AppState(
        dataset_id=DEFAULT_DATASET_ID,
        name="Baseline",
        data_dir=FIXTURES_DIR,
        ground_truth_dir=BASELINE_GT_DIR,
    )
    dataset_c = AppState(
        dataset_id=DATASET_C_ID,
        name="Dataset C (normalized)",
        data_dir=dataset_c_dir,
        ground_truth_dir=None,
    )
    baseline.load(config=cfg)
    dataset_c.load(config=cfg)
    return baseline, dataset_c


@pytest.fixture
def client(api_states: tuple[AppState, AppState]) -> TestClient:
    """Register the loaded datasets in the global registry and return a test client."""
    registry.clear()
    for state in api_states:
        registry.register(state)
    return TestClient(app)


def _ollama_response(text: str) -> MagicMock:
    """Build a mocked urlopen() response carrying an Ollama explanation."""
    resp = MagicMock()
    resp.__enter__.return_value = resp
    resp.getcode.return_value = 200
    resp.read.return_value = json.dumps({"response": text}).encode("utf-8")
    return resp


def test_health_endpoint(client: TestClient):
    """GET /health must return 200 OK with metadata."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["version"] == "0.1.0"
    assert data["dataset"] == "baseline"
    assert "identities_count" in data
    assert "findings_count" in data
    assert data["snapshot_date"] == "2026-10-12"


def test_identities_pagination(client: TestClient):
    """GET /identities must return paginated results."""
    response = client.get("/identities?page=1&size=5")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data
    assert data["page"] == 1
    assert data["size"] == 5
    assert len(data["items"]) <= 5
    if data["items"]:
        item = data["items"][0]
        assert "identity_id" in item
        assert "identity_kind" in item


def test_identities_filtering_by_kind(client: TestClient):
    """GET /identities?kind=service must return only service identities."""
    response = client.get("/identities?kind=service&size=10")
    assert response.status_code == 200
    data = response.json()
    for item in data["items"]:
        assert item["identity_kind"] == "service"


def test_identities_validation_error(client: TestClient):
    """GET /identities with invalid page number must return 422."""
    response = client.get("/identities?page=0")
    assert response.status_code == 422


def test_get_identity_by_id_positive(client: TestClient):
    """GET /identities/{id} must return full identity detail."""
    list_res = client.get("/identities?size=1")
    items = list_res.json()["items"]
    if not items:
        pytest.skip("No identities loaded in fixture state")

    target_id = items[0]["identity_id"]
    response = client.get(f"/identities/{target_id}")
    assert response.status_code == 200
    data = response.json()
    assert data["identity_id"] == target_id
    assert "findings" in data
    assert "overall_grant_path" in data


def test_get_identity_by_id_not_found(client: TestClient):
    """GET /identities/{id} for non-existent ID must return 404."""
    response = client.get("/identities/NONEXISTENT_USER_9999")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_findings_pagination_and_filtering(client: TestClient):
    """GET /findings must return paginated findings and accept filters."""
    response = client.get("/findings?page=1&size=10")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total" in data
    assert data["page"] == 1

    if data["items"]:
        f = data["items"][0]
        rule = f["rule"]
        rule_res = client.get(f"/findings?rule={rule}")
        assert rule_res.status_code == 200
        for item in rule_res.json()["items"]:
            assert item["rule"].lower() == rule.lower()


def test_get_finding_by_id_positive(client: TestClient):
    """GET /findings/{id} must return single finding details."""
    list_res = client.get("/findings?size=1")
    items = list_res.json()["items"]
    if not items:
        pytest.skip("No findings generated from fixture data")

    target_id = items[0]["finding_id"]
    response = client.get(f"/findings/{target_id}")
    assert response.status_code == 200
    data = response.json()
    assert data["finding_id"] == target_id
    assert "evidence" in data
    assert "recommended_action" in data


def test_get_finding_by_id_not_found(client: TestClient):
    """GET /findings/{id} for non-existent ID must return 404."""
    response = client.get("/findings/FND-nonexistent-123")
    assert response.status_code == 404


def test_evaluation_endpoint(client: TestClient):
    """GET /evaluation must return scenario metrics for valid split."""
    if not Path("data/processed/gt").exists():
        pytest.skip("Ground truth data not available in this environment")

    response = client.get("/evaluation?split=train")
    assert response.status_code == 200
    data = response.json()
    assert data["split"] == "train"
    assert data["dataset"] == "baseline"
    assert data["available"] is True
    assert "scenarios" in data
    assert "traps" in data


def test_evaluation_endpoint_invalid_split(client: TestClient):
    """GET /evaluation with invalid split must return 400."""
    response = client.get("/evaluation?split=invalid_split")
    assert response.status_code == 400


def test_evaluation_endpoint_ml_comparison(client: TestClient):
    """GET /evaluation must return ml_comparison block when GT data is available."""
    if not Path("data/processed/gt").exists():
        pytest.skip("Ground truth data not available in this environment")

    response = client.get("/evaluation?split=train")
    assert response.status_code == 200
    data = response.json()
    assert "ml_comparison" in data
    ml_comp = data["ml_comparison"]
    assert ml_comp is not None
    assert "target_scenarios" in ml_comp
    assert "normal" in ml_comp
    assert "traps" in ml_comp
    assert "honesty_notes" in ml_comp


# --------------------------------------------------------------------------- #
# Datasets: GET /datasets
# --------------------------------------------------------------------------- #


def test_datasets_list(client: TestClient):
    """GET /datasets lists every registered dataset with counts and GT availability."""
    response = client.get("/datasets")
    assert response.status_code == 200
    data = response.json()

    assert [d["id"] for d in data] == ["baseline", "dataset_c"]
    for item in data:
        assert set(item) == {
            "id",
            "name",
            "identities_count",
            "findings_count",
            "evaluation_available",
        }
        assert isinstance(item["evaluation_available"], bool)

    by_id = {d["id"]: d for d in data}
    assert by_id["baseline"]["name"] == "Baseline"
    assert by_id["dataset_c"]["name"] == "Dataset C (normalized)"
    # dataset_c has no ground-truth labels, whatever is on disk.
    assert by_id["dataset_c"]["evaluation_available"] is False

    # Counts agree with what each dataset's own endpoints report.
    for dataset_id, item in by_id.items():
        health = client.get("/health", params={"dataset": dataset_id}).json()
        findings = client.get("/findings", params={"dataset": dataset_id, "size": 1}).json()
        assert item["identities_count"] == health["identities_count"] > 0
        assert item["findings_count"] == health["findings_count"] == findings["total"]


def test_datasets_list_only_baseline_when_dataset_c_not_registered(api_states):
    """With dataset_c absent, /datasets lists baseline alone."""
    registry.clear()
    registry.register(api_states[0])
    response = TestClient(app).get("/datasets")
    assert response.status_code == 200
    assert [d["id"] for d in response.json()] == ["baseline"]


def test_evaluation_available_requires_both_ground_truth_files(tmp_path: Path):
    """A dataset reports evaluation_available only when both GT files exist."""
    state = AppState(ground_truth_dir=tmp_path)
    assert state.evaluation_available is False
    (tmp_path / "GT_Labels.parquet").touch()
    assert state.evaluation_available is False
    (tmp_path / "GT_IdentityLinks.parquet").touch()
    assert state.evaluation_available is True
    assert AppState(ground_truth_dir=None).evaluation_available is False


# --------------------------------------------------------------------------- #
# Registry and default registration
# --------------------------------------------------------------------------- #


def test_register_default_datasets_skips_missing_dataset_c(tmp_path: Path):
    """dataset_c is registered only if its folder exists."""
    reg = DatasetRegistry()
    register_default_datasets(
        reg,
        dataset_c_dir=tmp_path / "does_not_exist",
        unified_dir=tmp_path / "no_unified",
    )
    assert [s.dataset_id for s in reg.states()] == ["baseline"]


def test_register_default_datasets_adds_dataset_c_when_folder_exists(tmp_path: Path):
    """When the folder exists, dataset_c is registered next to baseline."""
    reg = DatasetRegistry()
    register_default_datasets(
        reg,
        dataset_c_dir=tmp_path,
        unified_dir=tmp_path / "no_unified",
    )
    assert [s.dataset_id for s in reg.states()] == ["baseline", "dataset_c"]

    baseline = reg.get("baseline")
    assert baseline is not None
    assert baseline.data_dir is None  # loader's default processed layout
    assert baseline.ground_truth_dir == BASELINE_GT_DIR

    dataset_c = reg.get("dataset_c")
    assert dataset_c is not None
    assert dataset_c.data_dir == tmp_path
    assert dataset_c.ground_truth_dir is None


def test_register_default_datasets_adds_unified_when_folder_exists(tmp_path: Path):
    """When the folder exists with tables, unified is registered as default."""
    unified_p = tmp_path / "unified"
    unified_p.mkdir()
    (unified_p / "HR_Records.parquet").touch()

    reg = DatasetRegistry()
    register_default_datasets(
        reg,
        dataset_c_dir=tmp_path / "no_c",
        unified_dir=unified_p,
    )
    assert [s.dataset_id for s in reg.states()] == ["unified", "baseline"]
    unified = reg.get("unified")
    assert unified is not None
    assert unified.data_dir == unified_p
    assert unified.ground_truth_dir is None


def test_register_default_datasets_is_idempotent(tmp_path: Path):
    """Registering twice keeps the existing (possibly loaded) states."""
    reg = DatasetRegistry()
    register_default_datasets(
        reg,
        dataset_c_dir=tmp_path,
        unified_dir=tmp_path / "no_unified",
    )
    first_baseline, first_c = reg.get("baseline"), reg.get("dataset_c")
    register_default_datasets(
        reg,
        dataset_c_dir=tmp_path,
        unified_dir=tmp_path / "no_unified",
    )
    assert reg.get("baseline") is first_baseline
    assert reg.get("dataset_c") is first_c
    assert len(reg.states()) == 2


def test_load_all_continues_after_a_dataset_fails(tmp_path: Path):
    """A dataset that cannot be loaded must not stop the others from loading."""
    cfg = load_config()
    cfg["paths"]["fixtures"] = str(FIXTURES_DIR)

    reg = DatasetRegistry()
    broken = reg.register(AppState("broken", "Broken", data_dir=tmp_path / "missing"))
    good = reg.register(AppState("good", "Good", data_dir=FIXTURES_DIR))
    reg.load_all(config=cfg)

    assert broken.is_loaded is False
    assert good.is_loaded is True
    assert len(good.identities_by_id) > 0


# --------------------------------------------------------------------------- #
# The ``dataset`` query parameter
# --------------------------------------------------------------------------- #


def test_dataset_param_defaults_to_baseline(client: TestClient):
    """Omitting ?dataset= is the same as ?dataset=baseline."""
    assert client.get("/health").json() == client.get("/health?dataset=baseline").json()
    assert client.get("/findings?size=500").json() == (
        client.get("/findings?size=500&dataset=baseline").json()
    )
    assert client.get("/identities?size=500").json() == (
        client.get("/identities?size=500&dataset=baseline").json()
    )


def test_dataset_param_selects_dataset(client: TestClient):
    """?dataset=dataset_c serves dataset_c's data, not baseline's."""
    baseline_stale = client.get("/findings?rule=stale_token").json()["total"]
    dataset_c_stale = client.get("/findings?rule=stale_token&dataset=dataset_c").json()["total"]
    assert baseline_stale > 0
    assert dataset_c_stale == 0

    baseline_total = client.get("/findings").json()["total"]
    dataset_c_total = client.get("/findings?dataset=dataset_c").json()["total"]
    assert dataset_c_total == baseline_total - baseline_stale

    health = client.get("/health?dataset=dataset_c").json()
    assert health["dataset"] == "dataset_c"
    assert health["findings_count"] == dataset_c_total


def test_identities_accept_dataset_param(client: TestClient):
    """GET /identities?dataset=dataset_c paginates dataset_c's identities."""
    response = client.get("/identities?dataset=dataset_c&page=1&size=5")
    assert response.status_code == 200
    data = response.json()
    assert data["size"] == 5
    assert len(data["items"]) == 5
    assert data["total"] == client.get("/health?dataset=dataset_c").json()["identities_count"]


def test_identity_detail_uses_selected_dataset(client: TestClient):
    """GET /identities/{id}?dataset=... returns that dataset's findings for the identity."""
    stale = client.get("/findings?rule=stale_token&size=1").json()["items"][0]
    identity_id = stale["identity_id"]

    baseline = client.get(f"/identities/{identity_id}")
    dataset_c = client.get(f"/identities/{identity_id}", params={"dataset": "dataset_c"})

    assert baseline.status_code == 200
    assert dataset_c.status_code == 200
    assert any(f["rule"] == "stale_token" for f in baseline.json()["findings"])
    assert not any(f["rule"] == "stale_token" for f in dataset_c.json()["findings"])
    assert dataset_c.json()["findings_count"] == len(dataset_c.json()["findings"])


def test_finding_lookup_is_scoped_to_dataset(client: TestClient):
    """A finding that exists only in baseline is a 404 when asked of dataset_c."""
    stale_id = client.get("/findings?rule=stale_token&size=1").json()["items"][0]["finding_id"]

    assert client.get(f"/findings/{stale_id}").status_code == 200
    assert client.get(f"/findings/{stale_id}?dataset=baseline").status_code == 200

    response = client.get(f"/findings/{stale_id}?dataset=dataset_c")
    assert response.status_code == 404
    assert "finding" in response.json()["detail"].lower()


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/health"),
        ("get", "/identities"),
        ("get", "/identities/E100333"),
        ("get", "/findings"),
        ("get", "/findings/FND-stale_token-TOK-000064"),
        ("post", "/findings/FND-stale_token-TOK-000064/explain"),
        ("get", "/evaluation"),
    ],
)
def test_unknown_dataset_returns_404(client: TestClient, method: str, path: str):
    """Every dataset-aware endpoint answers 404 for an unknown dataset id."""
    response = getattr(client, method)(path, params={"dataset": UNKNOWN_DATASET})
    assert response.status_code == 404
    assert response.json()["detail"] == f"Dataset '{UNKNOWN_DATASET}' not found"


def test_unknown_dataset_is_404_even_for_valid_ids(client: TestClient):
    """The dataset is resolved before the id, so the 404 names the dataset."""
    stale_id = client.get("/findings?rule=stale_token&size=1").json()["items"][0]["finding_id"]
    response = client.get(f"/findings/{stale_id}", params={"dataset": UNKNOWN_DATASET})
    assert response.status_code == 404
    assert "dataset" in response.json()["detail"].lower()


def test_explain_cache_is_scoped_per_dataset(client: TestClient):
    """The same finding id in two datasets must not share a cached explanation."""
    baseline_ids = {f["finding_id"] for f in client.get("/findings?size=500").json()["items"]}
    dataset_c_ids = {
        f["finding_id"] for f in client.get("/findings?size=500&dataset=dataset_c").json()["items"]
    }
    shared = sorted(baseline_ids & dataset_c_ids)
    assert shared, "fixtures should yield at least one finding id common to both datasets"
    finding_id = shared[0]

    clear_cache()
    try:
        responses = [
            _ollama_response("Explanation for baseline."),
            _ollama_response("Explanation for dataset_c."),
        ]
        with patch("urllib.request.urlopen", side_effect=responses) as urlopen:
            first = client.post(f"/findings/{finding_id}/explain").json()
            other = client.post(f"/findings/{finding_id}/explain?dataset=dataset_c").json()
            repeat = client.post(f"/findings/{finding_id}/explain?dataset=baseline").json()

        assert first["explanation"] == "Explanation for baseline."
        assert other["explanation"] == "Explanation for dataset_c."
        assert repeat["explanation"] == "Explanation for baseline."  # served from cache
        assert urlopen.call_count == 2
    finally:
        clear_cache()


# --------------------------------------------------------------------------- #
# Evaluation for datasets without ground truth
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("split", ["train", "test", "holdout"])
def test_evaluation_unavailable_for_dataset_c(client: TestClient, split: str):
    """dataset_c has no ground-truth labels: 200 with available=false, never a 500."""
    response = client.get("/evaluation", params={"dataset": "dataset_c", "split": split})
    assert response.status_code == 200
    data = response.json()

    assert data["available"] is False
    assert data["dataset"] == "dataset_c"
    assert data["split"] == split
    assert "ground-truth" in data["message"].lower()
    assert data["scenarios"] == {}
    assert data["traps"] == {}
    assert data["findings_by_rule"] == {}
    assert data["ml_comparison"] is None

    health = client.get("/health?dataset=dataset_c").json()
    assert data["total_identities"] == health["identities_count"]
    assert data["total_findings"] == health["findings_count"]


def test_evaluation_invalid_split_is_still_400_for_dataset_c(client: TestClient):
    """Split validation applies to every dataset, including those without GT."""
    response = client.get("/evaluation?dataset=dataset_c&split=invalid_split")
    assert response.status_code == 400


def test_evaluation_unavailable_when_ground_truth_files_are_missing(
    client: TestClient, tmp_path: Path
):
    """A dataset whose GT files are absent returns the unavailable response, not a 500."""
    registry.register(
        AppState(dataset_id="no_gt", name="No GT", ground_truth_dir=tmp_path / "missing")
    )
    response = client.get("/evaluation?dataset=no_gt")
    assert response.status_code == 200
    data = response.json()
    assert data["available"] is False
    assert data["dataset"] == "no_gt"
    assert "No GT" in data["message"]


def test_evaluation_unavailable_for_unified(client: TestClient, tmp_path: Path):
    """Unified corpus has no ground-truth labels: returns HTTP 200 with available=false."""
    registry.register(
        AppState(
            dataset_id=UNIFIED_ID,
            name="Unified (All Datasets)",
            data_dir=tmp_path,
            ground_truth_dir=None,
        )
    )
    response = client.get(f"/evaluation?dataset={UNIFIED_ID}&split=train")
    assert response.status_code == 200
    data = response.json()
    assert data["available"] is False
    assert data["dataset"] == UNIFIED_ID
    assert "ground-truth" in data["message"].lower()
    assert data["scenarios"] == {}
    assert data["traps"] == {}
    assert data["findings_by_rule"] == {}
