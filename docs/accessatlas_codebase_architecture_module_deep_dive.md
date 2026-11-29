# AccessAtlas — Codebase Architecture & Module Deep Dive

This document provides a code-level walkthrough of **AccessAtlas**: how data enters the system, how heterogeneous sources are normalized and unified into a single analytical corpus, how identities and privilege graphs are constructed, how deterministic rules and machine learning detect security risks, and how the REST API and React frontend serve the results.

---

## 1. End-to-End Execution Pipeline

When AccessAtlas starts or runs via CLI, data flows through eight sequential stages—each strictly isolated from ground-truth labels:

```text
Raw Heterogeneous Exports (Excel, CSV, JSON)
   │
   ▼  [1] Ingestion & Schema Validation (accessatlas/ingestion/)
Canonical Parquet Tables (23 tables per dataset, Pandera-validated)
   │
   ▼  [2] Normalization & Dataset Unification (accessatlas/normalization/)
Unified Canonical Corpus (data/normalized/unified/, namespace-prefixed DS1_ & DSC_)
   │
   ▼  [3] Cross-Platform Identity Resolution (accessatlas/resolution/)
Resolved Identities (~10,300) + Unresolved Accounts (with root-cause reason)
   │
   ▼  [4] Privilege Graph & Effective Tier Computation (accessatlas/graph/)
Directed Entitlement Graph (~28k+ nodes) + Effective Privilege Tiers + Escalations
   │
   ▼  [5] Deterministic Rule Evaluation & Context Suppression (accessatlas/rules/)
Rule-Based Findings (~4,920) filtered against Exceptions, On-Call & Scheduled Jobs
   │
   ▼  [6] Unsupervised Behavioral Anomaly Detection (accessatlas/ml/)
Isolation Forest Behavioral Outliers (~122 alerts calibrated at 2.0% alert budget)
   │
   ▼  [7] Local LLM Plain-English Explanation (accessatlas/llm/)
Actionable Remediation Summaries via Local Ollama (llama3.2:latest)
   │
   ▼  [8] FastAPI REST Layer & React Analyst Dashboard (accessatlas/api/, frontend/)
Unified Overview KPIs, Dynamic Rule Filters, Searchable Findings & GT Evaluation
```

---

## 2. Module-by-Module Code Walkthrough

### Module 1: Data Ingestion & Runtime Parquet Loader (`accessatlas/ingestion/`)
**Objective:** Convert raw enterprise exports into strictly typed, schema-enforced Parquet tables and provide a single runtime access layer for all downstream modules.

* **`accessatlas/ingestion/schemas.py`**:
  * Defines `SCHEMAS`, a dictionary of 23 **Pandera** `DataFrameSchema` contracts (`HR_Records`, `HR_RoleChanges`, `HR_Offboarding`, `AD_Users`, `AD_Groups`, `AD_GroupMembership`, `AWS_Users`, `AWS_Groups`, `AWS_Policies`, `AWS_UserGroups`, `AWS_PolicyAttach`, `Okta_Users`, `Okta_Groups`, `Okta_GroupMembership`, `Okta_AdminRoles`, `Okta_Apps`, `Okta_AWS_Federation`, `Tier_Mapping`, `API_Tokens`, `Exceptions`, `OnCall_Roster`, `Scheduled_Jobs`, and `Audit_Events`).
  * Enforces column types, non-null invariants, allowed categorical values (e.g., `account_type` $\in$ `{"human", "service", "orphan"}`), and integer tier bounds (`0` to `3`).
* **`accessatlas/ingestion/cleaning.py`**:
  * Standardizes whitespace, null representations (`""`, `"N/A"`, `"None"`), and timestamp parsing across raw Excel/CSV inputs.
* **`accessatlas/ingestion/loader.py`**:
  * **`load_table(table_name, *, config, validate, fixture_dir)`**: The single runtime entry point called by the API and CLI scripts.
  * When `fixture_dir` is `None`, it loads Baseline data from `data/processed/core/` and `data/processed/events/`.
  * When `fixture_dir` is passed (e.g., `Path("data/normalized/unified")` or `Path("data/normalized/dataset_c")`), it loads `<fixture_dir>/<table_name>.parquet` directly and runs `SCHEMAS[table_name].validate(df, lazy=True)`.
* **`scripts/convert_data.py`**:
  * CLI utility that converts the initial Baseline Excel workbooks (`AccessAtlas_Dataset_Core.xlsx`, `AccessAtlas_Dataset_Events_Part1.xlsx`, `AccessAtlas_Dataset_Events_Part2.xlsx`) into Parquet under `data/processed/`.

---

### Module 2: Heterogeneous Schema Normalization & Dataset Unification (`accessatlas/normalization/`)
**Objective:** Ingest datasets generated with completely different schemas, file formats, and naming conventions; map them into the 23 canonical Pandera schemas; audit data quality; and merge multiple normalized datasets into one unified analytical corpus without ID collisions.

* **`config/normalization.yaml`**:
  * Declarative configuration defining field mappings, status/boolean/tier lookup dictionaries, composite ID prefixes, and expected nullable columns per external source.
* **`accessatlas/normalization/common.py`**:
  * Reusable transformation primitives: date/timestamp coercers (`DD-MON-YYYY` and epoch/ISO strings to UTC `datetime64[ns]`), boolean coercers (`NORMAL_ACCOUNT` $\rightarrow$ `True`, `ACCOUNTDISABLE` $\rightarrow$ `False`), tier normalizers, and collision-free deterministic ID generators using SHA-256 hashing over composite keys (`username|employee_id|email`).
* **`accessatlas/normalization/reporter.py`**:
  * **`QualityReporter`**: Tracks exact row counts read, duplicate rows dropped, fallback IDs generated, and intentionally null columns (where the source export lacked a field), exporting `quality_report.json` and `quality_report.md`.
* **`accessatlas/normalization/dataset_c.py`**:
  * **`load_and_normalize_dataset_c(raw_dir, output_dir, config)`**:
  * Ingests all 18 raw files in `data/external/dataset_c/` (`hr_system.xlsx`, `ad_users.csv`, `aws_credential_report.csv`, nested `okta_export.json`, `activity_events.csv`, `service_account_inventory.csv`, `api_tokens.csv`, `scheduled_jobs.csv`, etc.).
  * **Key Transformations:**
    1. **Composite Deterministic IDs:** Generates `AD-######` and `AWS-USR-######` IDs from `username|employee_id|email` so distinct employees sharing identical usernames across departments never merge silently, writing the audit trail to `id_map.csv`.
    2. **Audit Event Fallbacks:** Maps `(platform, username)` to canonical `account_id`; for events referencing deleted/unknown actors, generates deterministic fallback IDs (`{PLATFORM}-UNK-{hash}`).
    3. **AWS Nested Group Inheritance & Deduplication:** Flattens `Nested-Platform-Ops` $\rightarrow$ `Administrators` (`AdministratorAccess`) and removes exact duplicate rows (e.g., 2,274 duplicate rows in `AWS_UserGroups`).
    4. **Contract Compliance:** Never labels accounts as `"orphan"` during normalization (all non-service accounts are labeled `"human"` so the identity resolver performs orphan classification downstream) and never reads `ground_truth_*.csv` or `identity_links.csv`.
* **`accessatlas/normalization/pipeline.py` & `scripts/normalize_data.py`**:
  * **`normalize_dataset(...)`**: Dispatches normalization for individual external sources (`python scripts/normalize_data.py --dataset c --input data/external/dataset_c --output data/normalized/dataset_c`).
  * **`merge_normalized_datasets(...)`**: Activated via `python scripts/normalize_data.py --merge --output data/normalized/unified`.
    * Reads all 23 canonical Parquet tables from both **Baseline** (`data/processed/`) and **Dataset C** (`data/normalized/dataset_c/`).
    * Applies namespace prefixes (`DS1_` for Baseline, `DSC_` for Dataset C) across all primary keys, foreign keys, and group names (`employee_id`, `account_id`, `user_id`, `okta_id`, `group_name`, `ticket_id`, `exception_id`, `token_id`, `job_name`, `event_id`) so zero ID collisions occur when concatenating tables.
    * Deduplicates shared reference entries in `Tier_Mapping`, validates every combined table against Pandera `SCHEMAS`, and writes the unified 23-table corpus to `data/normalized/unified/`.
* **`scripts/check_normalized.py`**:
  * Standalone read-only diagnostic script that validates any normalized directory against all 23 Pandera schemas and runs M2 (Resolution), M3 (Graph), and M4 (Rules) end-to-end, printing detailed breakdowns and root-cause explanations for any zero-finding rules.

---

### Module 3: Cross-Platform Identity Resolution (`accessatlas/resolution/`)
**Objective:** Link fragmented platform accounts across Active Directory, AWS IAM, and Okta back to an authoritative HR employee record (`employee_id`) or service identity, while categorizing unlinked accounts for security review.

* **`accessatlas/resolution/resolver.py`**:
  * **`resolve_identities(hr, ad, aws, okta)`**:
  * **Multi-Stage Deterministic & Probabilistic Matching:**
    1. **Exact Employee ID Match:** Joins `AD_Users.employee_id`, `AWS_Users.tag_employee_id`, and `Okta_Users.employee_number` directly to `HR_Records.employee_id`.
    2. **Corporate Email Match:** Matches normalized corporate email addresses (`mail` / `tag_email` / `email`) against `HR_Records.email`.
    3. **Fuzzy Name Matching:** Uses token-based string similarity (`fuzzy_threshold: 70.0`, `ambiguity_margin: 3.0` from `config.yaml`) when IDs/emails are missing or mismatched.
  * **Outputs:**
    * `resolved_identities`: Unified identity records (~5,300 in Baseline, ~5,000 in Dataset C, **~10,300 in Unified**).
    * `unresolved_accounts`: Accounts that could not be safely linked, tagged with explicit diagnostic reasons: `signal_conflict` (e.g., email belongs to one employee while ID belongs to another), `ambiguous_name` (multiple close fuzzy candidates within the ambiguity margin), `low_confidence`, or `orphan_account`.

---

### Module 4: Privilege Graph & Effective Access Computation (`accessatlas/graph/`)
**Objective:** Model direct and transitive entitlements across AD, AWS, and Okta as a directed graph to compute every identity's true effective privilege tier and uncover hidden escalation paths.

* **`accessatlas/graph/builder.py`**:
  * **`build_privilege_graph(...)`**: Builds a directed graph (`networkx.DiGraph`) connecting:
    * `Identity` $\rightarrow$ `Platform Account` (AD / AWS / Okta)
    * `Platform Account` $\rightarrow$ `Group` $\rightarrow$ `Nested Parent Group` (`AD_GroupMembership`, `AWS_UserGroups`, `Okta_GroupMembership`)
    * `Group / Account` $\rightarrow$ `Role / Policy` (`AWS_PolicyAttach`, `Okta_AdminRoles`, `Okta_AWS_Federation`)
    * `Role / Policy` $\rightarrow$ `Privilege Tier` (`Tier 0` Critical/Super Admin, `Tier 1` High/Org Admin, `Tier 2` App/Power Admin, `Tier 3` Read-Only/Standard, resolved via `Tier_Mapping` and `config.yaml` fallbacks).
  * **`compute_identity_privileges(...)`**:
    * Traverses all reachable paths from each identity to determine their minimum (highest-privilege) `effective_tier` vs. their `direct_tier`.
    * Flags **`hidden_escalation = True`** whenever `effective_tier < direct_tier` (for example, a standard user who holds no direct admin roles but inherits `Tier 0` or `Tier 1` access via a nested group or Okta-to-AWS federation).

---

### Module 5: Deterministic Detection Rules & Context Suppression (`accessatlas/rules/`)
**Objective:** Detect high-confidence IAM posture and lifecycle violations using transparent rule logic while filtering out legitimate operational activity via context suppression.

* **`accessatlas/rules/detectors.py`**:
  * **`evaluate_all_rules(...)`**: Runs the deterministic rule suite against resolved identities, unresolved accounts, privilege records, HR lifecycle tables, tokens, and audit logs:
    1. `offboarding_gap`: Employee marked `terminated` in `HR_Records` (or past `termination_date`), yet still has active/enabled accounts in AD, AWS, or Okta.
    2. `nested_group_escalation`: Identity gains `Tier 0` or `Tier 1` administrative access indirectly through nested group inheritance (`hidden_escalation == True`).
    3. `cross_platform_admin`: Single identity simultaneously holds high-privilege (`Tier <= 1`) administrative access across two or more distinct platforms (e.g., both AWS `AdministratorAccess` and Okta `SUPER_ADMIN`).
    4. `dormant_admin`: High-privilege identity (`Tier <= 1`) whose `last_logon` / `last_login` exceeds `dormant_admin_days` (`60` days in `config.yaml`).
    5. `stale_token`: Active `API_Tokens` record exceeding `token_rotation_days` (`365` days) without rotation or `token_inactivity_days` (`90` days) without use.
    6. `expired_exception_active`: Privileged access granted via `Exceptions` whose `end_date` has passed `snapshot_date`, yet the privilege remains active without revocation confirmation.
    7. `orphan_account` / `orphaned_service_account`: Unowned accounts or service accounts lacking a valid active owner in `HR_Records`.
    8. `unlinked_account_review`: Accounts flagged in `unresolved_accounts` due to `signal_conflict`, `ambiguous_name`, or `low_confidence` that require analyst reconciliation.
* **`accessatlas/rules/suppression.py`**:
  * **`SuppressionEngine`**: Reduces false positives before findings reach the dashboard by cross-referencing operational context:
    * Active, approved `Exceptions` (`start_date <= snapshot_date <= end_date`).
    * Active shifts in `OnCall_Roster`.
    * Automated executions in `Scheduled_Jobs` matching expected time windows and `expected_source_ip`.
    * Recent onboarding (`new_hire_days: 30`) or recent transfers (`recent_role_change_days: 30` in `HR_RoleChanges`).

---

### Module 6: Unsupervised Behavioral Anomaly Detection (`accessatlas/ml/`)
**Objective:** Catch subtle behavioral anomalies in audit logs (such as compromised credentials or unusual data transfers) that do not trigger static configuration rules.

* **`accessatlas/ml/`**:
  * Extracts per-identity behavioral feature vectors from `Audit_Events` (login failure rates, off-hours activity ratios, distinct source IPs/countries, `bytes_transferred` spikes, and `privileged_action` counts).
  * Fits an **Isolation Forest** (`n_estimators: 100`, `random_state: 42`) and thresholds anomaly scores using `alert_budget_percentile: 2.0` (`config.yaml`)—emitting `behavioural_anomaly` findings calibrated to keep false alarms near zero on normal identities while surfacing high-risk outliers.

---

### Module 7: Local LLM Plain-English Explanations (`accessatlas/llm/`)
**Objective:** Generate concise, human-readable risk explanations and remediation steps for security findings while running 100% locally (zero external cloud data exposure).

* **`accessatlas/llm/explain.py`**:
  * Connects to a local **Ollama** server (`http://localhost:11434`, model `llama3.2:latest`, timeout `60s`) configured in `config.yaml`.
  * Formats structured finding evidence (rule ID, severity, affected platforms, privilege tier, and escalation path) within `max_input_chars: 1200` and returns a plain-English summary for the analyst UI, with graceful fallback when Ollama is offline.

---

### Module 8: Ground-Truth Isolation & Evaluation Engine (`accessatlas/evaluation/`)
**Objective:** Measure detection precision, recall, and F1 scores objectively while guaranteeing zero data leakage from ground-truth labels into any pipeline module.

* **`accessatlas/evaluation/identity_metrics.py`, `privilege_metrics.py`, `scenario_metrics.py`**:
  * Compares predicted identity links, effective tiers, and findings against `ground_truth_*.csv` across `train`, `test`, and `holdout` splits (for Baseline).
  * For datasets without ground truth in the normalized directory (`unified` and `dataset_c`), returns a structured `"unavailable"` status rather than failing.
* **`tests/test_gt_isolation.py`**:
  * 29 automated AST/import and file-access tests verifying that `ingestion`, `normalization`, `resolution`, `graph`, `rules`, `ml`, and `llm` never import `accessatlas.evaluation` or touch ground-truth files.

---

### Module 9: Multi-Dataset REST API & React Analyst Console (`accessatlas/api/`, `frontend/`)
**Objective:** Expose the unified corpus and individual datasets through a fast, typed REST API and an interactive analyst dashboard.

* **`accessatlas/api/main.py` & `accessatlas/api/schemas.py`**:
  * **`APIState` Registry:** Loads available datasets at startup (`unified` from `data/normalized/unified/`, `baseline` from `data/processed/`, and `dataset_c` from `data/normalized/dataset_c/`), setting **`unified`** as the default active dataset so all ~10,300 identities and ~5,000 findings are analyzed together in one view.
  * **Key Endpoints:**
    * `GET /api/datasets`: Lists all loaded datasets, identity/finding counts, default dataset ID, and ground-truth evaluation availability.
    * `GET /api/overview?dataset=unified`: Returns aggregated KPIs (total identities, resolved vs. unresolved counts, total findings, severity breakdown, and rule distribution).
    * `GET /api/findings?dataset=unified&rule=...&severity=...`: Paginated, severity-sorted findings endpoint supporting dynamic filtering by `rule_id`, `severity`, and search query.
    * `GET /api/identities?dataset=unified`: Searchable directory of resolved identities and their effective privilege tiers.
    * `GET /api/evaluation?dataset=...`: Returns Precision/Recall/F1 metrics when ground truth is available, or a graceful status message otherwise.
* **`frontend/src/`**:
  * **`context/DatasetContext.jsx` & `components/Navbar.jsx`**: Fetches `/api/datasets`, defaults to `unified`, and provides a top-bar switcher to inspect `Unified`, `Baseline`, or `Dataset C` on demand.
  * **`pages/Overview.jsx`**: Renders KPI summary cards and interactive distribution charts across all active rules and severity levels.
  * **`pages/Findings.jsx`**: Dynamically populates the **Rule** filter dropdown from the active dataset's actual backend `rule_id` values (`fetchDatasetRules()` in `frontend/src/api.js`), ensuring every dropdown option matches the Overview chart and returns live findings.
  * **`pages/Evaluation.jsx`**: Displays split-wise precision/recall tables for Baseline and an informative status banner when viewing Unified or Dataset C.

---

## 3. Verification & Test Suite Architecture (`tests/`)

AccessAtlas is verified by **291 automated tests** (`python -m pytest tests/ -q`):

| Test Suite | File(s) | Coverage Focus |
| :--- | :--- | :--- |
| **Ingestion & Schemas** | `tests/ingestion/test_*.py` | Parquet loading, cleaning, and all 23 Pandera schema contracts |
| **Normalization & Unification** | `tests/normalization/test_common.py`, `test_dataset_c.py`, `test_unified.py` | Common normalizers, Dataset C 23-table conversion, `DS1_`/`DSC_` collision-free merge, and referential integrity |
| **Identity Resolution** | `tests/test_resolution.py` | Deterministic & fuzzy matching, conflict/ambiguity classification |
| **Privilege Graph** | `tests/test_graph.py` | Group traversal, nested inheritance, hidden escalation detection |
| **Rules & Suppression** | `tests/test_rules.py` | All detection rules and context suppression (exceptions, on-call, jobs) |
| **ML & LLM** | `tests/test_ml.py`, `tests/test_llm.py` | Isolation Forest alert budget calibration and Ollama prompt/fallback handling |
| **Ground-Truth Isolation** | `tests/test_gt_isolation.py` | Strict zero-leakage guarantees across all non-evaluation modules |
| **REST API** | `tests/test_api.py` | Multi-dataset endpoints (`unified`, `baseline`, `dataset_c`), pagination, filtering, and evaluation guards |