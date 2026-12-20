#!/usr/bin/env python3
"""EndpointOps embedded query datastore (SQLite, encrypted at rest via SQLCipher).

Holds the update_events/known_packages query tables, the vulnerability and patch-catalog caches, and the
generic `json_documents` table that stores the operational stores (users.json, enrollment-tokens.json,
endpoints.json, jobs.json), which EndpointOpsServer.py's read_json()/write_json_atomic() redirect here.
An existing plaintext file is imported, its round-trip verified, and only then deleted, so no plaintext
copy of password hashes/MFA secrets/tokens/endpoint inventory remains on disk.

Each call opens and closes its own connection (no pooled/global state,
consistent with the rest of this codebase's "read fresh, no caching"
style) and does its work inside one WAL-mode transaction via the
connection's own `with conn:` context manager, so SQLite's writer serialization keeps concurrent
requests from corrupting data.

The database file itself is whole-database encrypted via SQLCipher
(`sqlcipher3-binary`, a self-contained PyPI wheel -- no native
apt/dnf/yum/zypper SQLCipher package is required). This is a deliberate
choice over field-level encryption of individual columns: it protects
every column uniformly and keeps LIKE-based search (`search_known_packages`) fully functional,
since encryption happens below the SQL engine.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Make the sibling module importable whether run directly or loaded by path.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_secure_files as secure_files
from typing import Any, Dict, Iterator, List, Optional, Tuple

from sqlcipher3 import dbapi2 as sqlite3

DB_FILENAME = "endpointops.db"
DATASTORE_KEY_FILENAME = "datastore.key"
# Owned/writable by the webapp's service account, in the excluded (not backed-up) trust tier so a stolen backup archive cannot also decrypt the database it contains.
DEFAULT_DATASTORE_KEY_FILE = Path("/etc/endpointops-privileged/webapp-secrets") / DATASTORE_KEY_FILENAME

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS update_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        endpoint_identity TEXT NOT NULL,
        platform TEXT NOT NULL,
        package_id TEXT NOT NULL,
        package_name TEXT,
        from_version TEXT,
        to_version TEXT,
        result TEXT NOT NULL,
        occurred_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_update_events_endpoint ON update_events(endpoint_identity, occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_update_events_package ON update_events(package_id, occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_update_events_run ON update_events(run_id)",
    # Ingestion re-scans summaries on every request, so record_update_events() sees the same run_id/package_id pairs repeatedly; this constraint plus INSERT OR IGNORE keeps that idempotent.
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_update_events_run_package ON update_events(run_id, package_id)",
    """
    CREATE TABLE IF NOT EXISTS known_packages (
        package_id TEXT PRIMARY KEY,
        package_name TEXT,
        platforms TEXT NOT NULL DEFAULT '',
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        seen_count INTEGER NOT NULL DEFAULT 1
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_known_packages_name ON known_packages(package_name)",
    # Upstream catalogue, separate from known_packages (what the fleet has been observed running). Refreshed wholesale from a package manager's index.
    # Identity only: id, display name, publisher, version string. No installer URL or hash; the endpoint resolves those itself.
    """
    CREATE TABLE IF NOT EXISTS package_catalog (
        source TEXT NOT NULL,
        package_id TEXT NOT NULL,
        package_name TEXT NOT NULL DEFAULT '',
        publisher TEXT NOT NULL DEFAULT '',
        latest_version TEXT NOT NULL DEFAULT '',
        moniker TEXT NOT NULL DEFAULT '',
        refreshed_at TEXT NOT NULL,
        PRIMARY KEY (source, package_id)
    )
    """,
    # package_name and moniker are what an admin actually types ("7-Zip",
    # "chrome"); package_id is already covered by the primary key's own index.
    "CREATE INDEX IF NOT EXISTS idx_package_catalog_name ON package_catalog(package_name)",
    "CREATE INDEX IF NOT EXISTS idx_package_catalog_moniker ON package_catalog(moniker)",
    # Current state, not an append-only log: a scan replaces each scanned endpoint's prior rows (see replace_vulnerability_findings_for_endpoint).
    """
    CREATE TABLE IF NOT EXISTS vulnerability_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        endpoint_identity TEXT NOT NULL,
        package_name TEXT NOT NULL,
        package_version TEXT NOT NULL,
        ecosystem TEXT NOT NULL,
        vuln_id TEXT NOT NULL,
        scan_run_id TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_findings_endpoint_pkg_vuln ON vulnerability_findings(endpoint_identity, package_name, vuln_id)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_vuln_id ON vulnerability_findings(vuln_id)",
    # Supports query_vulnerability_counts_by(paths, group_by='package', ...).
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_package ON vulnerability_findings(package_name)",
    # Deduplicated detail cache keyed by OSV vuln ID, separate from the
    # per-endpoint findings above -- a widely-deployed CVE affecting
    # hundreds of endpoints gets its detail fetched from OSV once per scan
    # run, not once per affected endpoint (OSV's batch query endpoint only
    # returns vuln IDs; full detail needs a separate per-ID call).
    """
    CREATE TABLE IF NOT EXISTS vulnerability_details (
        vuln_id TEXT PRIMARY KEY,
        cve_id TEXT,
        severity TEXT,
        summary TEXT,
        references_json TEXT NOT NULL DEFAULT '[]',
        fetched_at TEXT NOT NULL
    )
    """,
    # Fleet-wide daily snapshot, one row per vulnerability scan run. Append-only, so trend charts have history.
    # Written by record_vulnerability_history_snapshot(); pruned by prune_vulnerability_history() per Retention.VulnerabilityHistoryRetentionDays.
    # CISA's Known Exploited Vulnerabilities catalogue, a separate table rather than flags on vulnerability_details.
    # The two are filled by independent jobs in either order, and a join at query time never reads a CVE as not known to be exploited just because one job ran first.
    """
    CREATE TABLE IF NOT EXISTS kev_catalog (
        cve_id TEXT PRIMARY KEY,
        vendor_project TEXT,
        product TEXT,
        vulnerability_name TEXT,
        date_added TEXT,
        due_date TEXT,
        known_ransomware INTEGER NOT NULL DEFAULT 0,
        fetched_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vulnerability_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_run_id TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        total_findings INTEGER NOT NULL DEFAULT 0,
        critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0,
        medium_count INTEGER NOT NULL DEFAULT 0,
        low_count INTEGER NOT NULL DEFAULT 0,
        unknown_count INTEGER NOT NULL DEFAULT 0,
        affected_endpoint_count INTEGER NOT NULL DEFAULT 0,
        distinct_cve_count INTEGER NOT NULL DEFAULT 0
    )
    """,
    # One row per UTC day: the fleet's conformance counts as they stood the first time they were read that day, so the
    # Compliance page can put last week beside today. Written by record_conformance_snapshot() from
    # GET /api/admin/conformance/history; pruned by prune_conformance_history() per
    # Retention.ConformanceHistoryRetentionDays. Nothing here is back-filled: a day nobody read has no row.
    """
    CREATE TABLE IF NOT EXISTS conformance_history (
        day TEXT PRIMARY KEY,
        captured_at TEXT NOT NULL,
        total INTEGER NOT NULL DEFAULT 0,
        ok INTEGER NOT NULL DEFAULT 0,
        warning INTEGER NOT NULL DEFAULT 0,
        failed INTEGER NOT NULL DEFAULT 0,
        stale INTEGER NOT NULL DEFAULT 0,
        checks_json TEXT NOT NULL DEFAULT '{}',
        open_cases INTEGER
    )
    """,
    # Host and fleet figures recorded by the metrics sampler (endpointops-metrics-sample.timer), one row per sample, ts in UTC
    # epoch seconds. Every figure is nullable: a figure that could not be read is NULL, never 0, and a minute nobody sampled has no
    # row. Raw rows are rolled into metric_samples_hourly (averages) before they age out; see endpointops_metrichistory.py.
    """
    CREATE TABLE IF NOT EXISTS metric_samples (
        ts INTEGER PRIMARY KEY,
        cpu_percent REAL,
        memory_percent REAL,
        disk_percent REAL,
        net_rx_bytes_per_s REAL,
        net_tx_bytes_per_s REAL,
        conformance_percent REAL,
        open_vulnerabilities REAL,
        endpoints_reporting REAL,
        endpoints_total REAL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS metric_samples_hourly (
        ts INTEGER PRIMARY KEY,
        samples INTEGER NOT NULL DEFAULT 0,
        cpu_percent REAL,
        memory_percent REAL,
        disk_percent REAL,
        net_rx_bytes_per_s REAL,
        net_tx_bytes_per_s REAL,
        conformance_percent REAL,
        open_vulnerabilities REAL,
        endpoints_reporting REAL,
        endpoints_total REAL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_vuln_history_run ON vulnerability_history(scan_run_id)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_history_captured ON vulnerability_history(captured_at)",
    # Granular sibling of vulnerability_history: one row per (scan_run_id, endpoint_identity, vuln_id), so trend widgets can filter by severity/score/endpoint.
    # No unique index; write-once per scan run, guarded in record_vulnerability_history_snapshot().
    """
    CREATE TABLE IF NOT EXISTS vulnerability_history_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scan_run_id TEXT NOT NULL,
        captured_at TEXT NOT NULL,
        endpoint_identity TEXT NOT NULL,
        vuln_id TEXT NOT NULL,
        severity_label TEXT,
        severity_score REAL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_vuln_history_findings_run ON vulnerability_history_findings(scan_run_id)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_history_findings_captured ON vulnerability_history_findings(captured_at)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_history_findings_endpoint ON vulnerability_history_findings(endpoint_identity)",
    # Per-user saved Dashboard Graphs-tab layouts. username is the account identifier, always normalized .strip().lower().
    """
    CREATE TABLE IF NOT EXISTS dashboard_layouts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        name TEXT NOT NULL,
        widgets_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_layouts_user_name ON dashboard_layouts(username, name)",
    "CREATE INDEX IF NOT EXISTS idx_dashboard_layouts_user ON dashboard_layouts(username)",
    # One row per user pointing at their last-viewed dashboard. No FOREIGN KEY; a dangling dashboard_id is read as no last-used dashboard.
    """
    CREATE TABLE IF NOT EXISTS dashboard_last_used (
        username TEXT PRIMARY KEY,
        dashboard_id INTEGER NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    # Per-user, per-page panel layout (order and 1/2/3 column span) for the .euGrid panel system. One row per (username, page).
    """
    CREATE TABLE IF NOT EXISTS panel_layouts (
        username TEXT NOT NULL,
        page TEXT NOT NULL,
        layout_json TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (username, page)
    )
    """,
    # MSRC CVRF monthly catalog cache, keyed by (product_id, cve_id) because the same CVE can carry a different FixedBuild per Windows product/version.
    """
    CREATE TABLE IF NOT EXISTS msrc_patch_catalog (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product_id TEXT NOT NULL,
        product_name TEXT NOT NULL,
        cve_id TEXT NOT NULL,
        kb_id TEXT,
        fixed_build TEXT NOT NULL,
        severity TEXT,
        severity_label TEXT,
        severity_score REAL,
        title TEXT,
        catalog_month TEXT NOT NULL,
        fetched_at TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_msrc_catalog_product_cve ON msrc_patch_catalog(product_id, cve_id)",
    "CREATE INDEX IF NOT EXISTS idx_msrc_catalog_product ON msrc_patch_catalog(product_id)",
    # Endpoints are matched to catalog rows by the resolved MSRC product name (see msrc_product_name_for_windows_endpoint), not the numeric product_id.
    "CREATE INDEX IF NOT EXISTS idx_msrc_catalog_product_name ON msrc_patch_catalog(product_name)",
    # Calendar months whose CVRF documents are already fetched and parsed into msrc_patch_catalog, so repeat runs fetch only new months.
    """
    CREATE TABLE IF NOT EXISTS msrc_catalog_months_fetched (
        month TEXT PRIMARY KEY,
        fetched_at TEXT NOT NULL
    )
    """,
    # Per-endpoint record of the Windows build last matched against MSRC, so a check-in can tell whether a reported WindowsBuildNumber/WindowsUBR is already reflected in vulnerability_findings or needs an incremental rescan (see maybe_queue_windows_rescan).
    # Its own table so writes do not contend with upsert_endpoint's ENDPOINTS_STORE_LOCK.
    """
    CREATE TABLE IF NOT EXISTS endpoint_scan_state (
        endpoint_identity TEXT PRIMARY KEY,
        last_scanned_build TEXT,
        last_scanned_ubr TEXT,
        last_scanned_at TEXT,
        last_scan_run_id TEXT
    )
    """,
    # Curated third-party Windows apps (e.g. 7-Zip/Chrome) matched via the NVD CPE API. Identifying the curated product for an InstalledSoftware entry needs a configured name pattern, but the NVD version match is exact (a full cpe:2.3:a:vendor:product:version string).
    # nvd_cpe_lookups tracks freshness separately from nvd_cpe_lookup_matches, so repeat scans only re-query stale or missing triples. CVE detail reuses vulnerability_details.
    """
    CREATE TABLE IF NOT EXISTS nvd_cpe_lookups (
        vendor TEXT NOT NULL,
        product TEXT NOT NULL,
        version TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        PRIMARY KEY (vendor, product, version)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS nvd_cpe_lookup_matches (
        vendor TEXT NOT NULL,
        product TEXT NOT NULL,
        version TEXT NOT NULL,
        cve_id TEXT NOT NULL,
        PRIMARY KEY (vendor, product, version, cve_id)
    )
    """,
    # Vulnerability engine: the estate's software as distinct products, the raw affected ranges cached per identified product, and the cases the engine is working.
    # Ranges are stored as the source gave them and compared locally, so nothing here is a verdict.
    """
    CREATE TABLE IF NOT EXISTS software_products (
        name_key TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        platform TEXT NOT NULL DEFAULT '',
        cpe_vendor TEXT NOT NULL DEFAULT '',
        cpe_product TEXT NOT NULL DEFAULT '',
        identity_status TEXT NOT NULL DEFAULT 'unmapped',
        endpoint_count INTEGER NOT NULL DEFAULT 0,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_software_products_cpe ON software_products(cpe_vendor, cpe_product)",
    """
    CREATE TABLE IF NOT EXISTS software_product_versions (
        name_key TEXT NOT NULL,
        version TEXT NOT NULL,
        endpoint_count INTEGER NOT NULL DEFAULT 0,
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        PRIMARY KEY (name_key, version)
    )
    """,
    # last_synced_at is the last SUCCESSFUL sync; a failed attempt moves only
    # last_attempt_at/last_error, so a product that synced once and then hit an
    # error keeps matching against what it already holds.
    """
    CREATE TABLE IF NOT EXISTS vuln_kb_products (
        cpe_vendor TEXT NOT NULL,
        cpe_product TEXT NOT NULL,
        last_synced_at TEXT,
        last_attempt_at TEXT,
        last_status TEXT NOT NULL DEFAULT 'never',
        last_error TEXT NOT NULL DEFAULT '',
        last_mode TEXT NOT NULL DEFAULT '',
        cve_count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (cpe_vendor, cpe_product)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vuln_kb_cves (
        cve_id TEXT NOT NULL,
        cpe_vendor TEXT NOT NULL,
        cpe_product TEXT NOT NULL,
        last_modified TEXT NOT NULL DEFAULT '',
        vuln_status TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        fetched_at TEXT NOT NULL,
        PRIMARY KEY (cve_id, cpe_vendor, cpe_product)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS vuln_kb_ranges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT NOT NULL,
        cpe_vendor TEXT NOT NULL,
        cpe_product TEXT NOT NULL,
        criteria TEXT NOT NULL DEFAULT '',
        exact_version TEXT NOT NULL DEFAULT '',
        start_including TEXT NOT NULL DEFAULT '',
        start_excluding TEXT NOT NULL DEFAULT '',
        end_including TEXT NOT NULL DEFAULT '',
        end_excluding TEXT NOT NULL DEFAULT '',
        component_hint TEXT NOT NULL DEFAULT '',
        node_operator TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_vuln_kb_ranges_product ON vuln_kb_ranges(cpe_vendor, cpe_product)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_kb_ranges_cve ON vuln_kb_ranges(cve_id, cpe_vendor, cpe_product)",
    # Affected-version ranges read from a source other than NVD (the CVE record's own vendor-written data, CISA's added data),
    # kept apart from vuln_kb_ranges so a refresh of either never rewrites the other. source names where a row came from.
    """
    CREATE TABLE IF NOT EXISTS vuln_source_ranges (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        cve_id TEXT NOT NULL,
        cpe_vendor TEXT NOT NULL,
        cpe_product TEXT NOT NULL,
        source TEXT NOT NULL,
        criteria TEXT NOT NULL DEFAULT '',
        exact_version TEXT NOT NULL DEFAULT '',
        start_including TEXT NOT NULL DEFAULT '',
        start_excluding TEXT NOT NULL DEFAULT '',
        end_including TEXT NOT NULL DEFAULT '',
        end_excluding TEXT NOT NULL DEFAULT '',
        component_hint TEXT NOT NULL DEFAULT '',
        node_operator TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_vuln_source_ranges_product ON vuln_source_ranges(cpe_vendor, cpe_product)",
    "CREATE INDEX IF NOT EXISTS idx_vuln_source_ranges_cve ON vuln_source_ranges(cve_id, source)",
    # One row per (CVE, source): when it was last read and what came back, so an absent record is not asked for again every run
    # and a failed read is retried sooner than a good one is refreshed. status: ok | absent | error.
    """
    CREATE TABLE IF NOT EXISTS vuln_source_fetch (
        cve_id TEXT NOT NULL,
        source TEXT NOT NULL,
        status TEXT NOT NULL,
        fetched_at TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (cve_id, source)
    )
    """,
    # One row per (domain, subject, target): a failure or gap the engine is working. Generic across domains.
    # state moves open -> resolving -> resolved | exhausted; nothing in here is ever counted as a pass or as a failure on its own.
    """
    CREATE TABLE IF NOT EXISTS resolution_cases (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL,
        subject TEXT NOT NULL,
        target TEXT NOT NULL,
        reason_code TEXT NOT NULL DEFAULT '',
        needs TEXT NOT NULL DEFAULT '',
        detail_json TEXT NOT NULL DEFAULT '{}',
        attempts_json TEXT NOT NULL DEFAULT '[]',
        state TEXT NOT NULL DEFAULT 'open',
        scan_run_id TEXT NOT NULL DEFAULT '',
        first_seen_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL,
        resolved_at TEXT
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_resolution_cases_key ON resolution_cases(domain, subject, target)",
    "CREATE INDEX IF NOT EXISTS idx_resolution_cases_state ON resolution_cases(domain, state)",
    # A rule the resolution loop proposed from evidence and an administrator decides. A data rule only: it says which
    # field an agent already reports carries a component's build, and creates no execution.
    # state: proposed -> approved | rejected; approved -> demoted. Each approval of the same
    # (vendor, product, hint) gets the next version, and only the latest approved one is used.
    """
    CREATE TABLE IF NOT EXISTS resolution_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        domain TEXT NOT NULL,
        vendor TEXT NOT NULL,
        product TEXT NOT NULL,
        hint TEXT NOT NULL,
        field TEXT NOT NULL,
        scheme TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL DEFAULT 'proposed',
        evidence_json TEXT NOT NULL DEFAULT '{}',
        proposed_at TEXT NOT NULL,
        decided_by TEXT NOT NULL DEFAULT '',
        decided_at TEXT,
        note TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_resolution_rules_key ON resolution_rules(domain, vendor, product, hint, state)",
    # One row per scheduled re-test of an approved rule: did its checks still hold on today's data.
    # A rule is withdrawn only after several in a row fail, never on one scan.
    """
    CREATE TABLE IF NOT EXISTS resolution_rule_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id INTEGER NOT NULL,
        checked_at TEXT NOT NULL,
        passed INTEGER NOT NULL,
        summary TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_resolution_rule_checks_rule ON resolution_rule_checks(rule_id, id)",
    # What each endpoint's capability broker reported it can do in a reconcile request. Absent means the endpoint has never reported.
    """
    CREATE TABLE IF NOT EXISTS endpoint_broker_features (
        endpoint_identity TEXT PRIMARY KEY,
        broker_version TEXT NOT NULL DEFAULT '',
        features_json TEXT NOT NULL DEFAULT '[]',
        reported_at TEXT NOT NULL
    )
    """,
    # Auto-discovered candidates for the curated third-party-apps list, found from the fleet's InstalledSoftware via NVD's CPE Dictionary keywordSearch.
    # A row only reaches the curated apps list in config.json through an explicit admin approve action.
    # installed_name_normalized (lowercased/trimmed) is the dedup key; 'no-match' (distinct from 'rejected') records that NVD had nothing usable for the name, so it does not keep consuming a discovery batch slot.
    """
    CREATE TABLE IF NOT EXISTS discovered_app_candidates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        installed_name TEXT NOT NULL,
        installed_name_normalized TEXT NOT NULL UNIQUE,
        fleet_occurrence_count INTEGER NOT NULL DEFAULT 1,
        suggested_cpe_vendor TEXT,
        suggested_cpe_product TEXT,
        suggested_cpe_name TEXT,
        nvd_title TEXT,
        match_confidence REAL,
        status TEXT NOT NULL DEFAULT 'pending',
        discovered_at TEXT NOT NULL,
        reviewed_at TEXT,
        reviewed_by TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_discovered_app_candidates_status ON discovered_app_candidates(status)",
    # Whole-JSON operational documents (local users, standard endpoints, enrollment tokens, jobs) stored in the encrypted DB; see read_json_document/write_json_document.
    # One row per logical store; content is the exact JSON the store would hold on disk.
    """
    CREATE TABLE IF NOT EXISTS json_documents (
        name TEXT PRIMARY KEY,
        content TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    # --- Conform (paid automation) desired-state/capability model, as relational tables so it can be queried by risk tier, capability, conflict state and endpoint.
    """
    CREATE TABLE IF NOT EXISTS desired_state_policies (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        scope_type TEXT NOT NULL,
        scope_value TEXT,
        capability TEXT NOT NULL,
        desired_args_json TEXT NOT NULL,
        risk_tier TEXT NOT NULL,
        maintenance_window_id TEXT,
        signature TEXT NOT NULL,
        signed_by_key_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT,
        enabled INTEGER NOT NULL DEFAULT 1,
        exclude_json TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_desired_state_policies_scope ON desired_state_policies(scope_type, scope_value, enabled)",
    "CREATE INDEX IF NOT EXISTS idx_desired_state_policies_capability ON desired_state_policies(capability)",
    # A policy for a high-risk capability is held before it is served: for a cooling-off period, or until a second
    # administrator releases it. A policy with no row here is served as it always was.
    """
    CREATE TABLE IF NOT EXISTS policy_holds (
        policy_id TEXT PRIMARY KEY,
        policy_version INTEGER NOT NULL,
        capability TEXT NOT NULL,
        mode TEXT NOT NULL,
        held_by TEXT NOT NULL,
        held_at TEXT NOT NULL,
        release_at TEXT,
        state TEXT NOT NULL,
        closed_by TEXT,
        closed_at TEXT
    )
    """,
    # Script.Run library: scripts reviewed once and then used by reference. A row is immutable apart from its status;
    # a changed script is a new version with its own review.
    """
    CREATE TABLE IF NOT EXISTS script_library (
        id TEXT NOT NULL,
        version INTEGER NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        interpreter TEXT NOT NULL,
        body_base64 TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        params_schema_json TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        risk_band TEXT NOT NULL,
        assessment_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        review_due TEXT NOT NULL,
        revoked_by TEXT,
        revoked_at TEXT,
        revoked_reason TEXT,
        PRIMARY KEY (id, version)
    )
    """,
    # One row: while open_until is in the future, new scripts may be created
    # (added to the library or signed from pasted text). Off by default.
    """
    CREATE TABLE IF NOT EXISTS script_authoring_window (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        open_until TEXT,
        opened_by TEXT,
        opened_at TEXT
    )
    """,
    # Server-side mirror of the endpoint broker's fixed capability set, used to validate a policy's capability before signing/serving it
    # and to gate policies on a minimum agent/broker version.
    """
    CREATE TABLE IF NOT EXISTS capability_catalog (
        capability TEXT PRIMARY KEY,
        min_agent_version TEXT,
        default_risk_tier TEXT NOT NULL,
        escape_hatch INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS remediation_runs (
        id TEXT PRIMARY KEY,
        policy_id TEXT NOT NULL,
        policy_version INTEGER NOT NULL,
        endpoint_identity TEXT NOT NULL,
        capability TEXT NOT NULL,
        state TEXT NOT NULL,
        before_state_json TEXT,
        after_state_json TEXT,
        attempt_count INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        actor TEXT,
        started_at TEXT,
        completed_at TEXT,
        verification_result TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_remediation_runs_endpoint ON remediation_runs(endpoint_identity, state)",
    "CREATE INDEX IF NOT EXISTS idx_remediation_runs_policy ON remediation_runs(policy_id, policy_version)",
    # Tracks a capability that keeps drifting back after being reconciled -- e.g. a GPO fighting EndpointOps -- so the reconciliation loop can trip
    # circuit_open instead of retrying forever.
    """
    CREATE TABLE IF NOT EXISTS reconciliation_conflicts (
        id TEXT PRIMARY KEY,
        endpoint_identity TEXT NOT NULL,
        capability TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        external_actor_guess TEXT,
        consecutive_reverts INTEGER NOT NULL DEFAULT 0,
        circuit_open INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_reconciliation_conflicts_endpoint_capability ON reconciliation_conflicts(endpoint_identity, capability)",
    # A setting that EndpointOps fixes and something else puts back (a Group Policy, a management tool, a script). One row per
    # (policy, version, endpoint): how many verified runs in a row had to change something, and whether the circuit is open, which
    # stops that policy being served to that endpoint until a new version is signed.
    """
    CREATE TABLE IF NOT EXISTS policy_drift (
        policy_id TEXT NOT NULL,
        policy_version INTEGER NOT NULL,
        endpoint_identity TEXT NOT NULL,
        capability TEXT NOT NULL,
        changed_streak INTEGER NOT NULL DEFAULT 0,
        first_changed_at TEXT,
        last_changed_at TEXT,
        circuit_open INTEGER NOT NULL DEFAULT 0,
        opened_at TEXT,
        PRIMARY KEY (policy_id, policy_version, endpoint_identity)
    )
    """,
    # Per-endpoint entitlement cache from the Licensing Authority service; one row per managed endpoint (one seat = one managed endpoint).
    # checked_at/expires_at mirror the Authority's issued_at/expires_at for the cached entitlement; see is_conform_entitled() and refresh_conform_entitlement_if_stale().
    # The cache never outlives or outranks a fresh answer.
    """
    CREATE TABLE IF NOT EXISTS conform_entitlements (
        endpoint_identity TEXT PRIMARY KEY,
        license_id TEXT NOT NULL,
        status TEXT NOT NULL,
        tier TEXT,
        capabilities_allowed_json TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
    )
    """,
    # Execution tickets: one row per (policy_hash, endpoint_identity), since an endpoint can be in scope for several policies and each needs its own ticket.
    # A cache of what the Licensing Authority's batch route signed: ticket_payload_b64/ticket_signature_b64 are stored verbatim and verified by the broker, not here.
    # Core only relays and caches.
    """
    CREATE TABLE IF NOT EXISTS conform_execution_tickets (
        policy_hash TEXT NOT NULL,
        endpoint_identity TEXT NOT NULL,
        capability TEXT NOT NULL,
        ticket_payload_b64 TEXT NOT NULL,
        ticket_signature_b64 TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        PRIMARY KEY (policy_hash, endpoint_identity)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_conform_execution_tickets_endpoint ON conform_execution_tickets(endpoint_identity)",
    # BitLocker recovery-key escrow. The Core stores ciphertext it cannot read:
    # each recovery password is sealed on the endpoint to an escrow public key
    # whose private half is only ever held passphrase-wrapped, so neither this
    # table nor a stolen copy of the database yields a key. Everything else
    # here is deliberately non-sensitive metadata, because a help desk has to
    # find the right record before anyone is asked to authorize revealing it --
    # protector_guid in particular is the Key ID shown on the recovery screen,
    # without which an operator cannot tell which of several escrowed keys the
    # machine in front of them is asking for.
    """
    CREATE TABLE IF NOT EXISTS bitlocker_recovery_keys (
        endpoint_identity TEXT NOT NULL,
        protector_guid TEXT NOT NULL,
        volume_guid TEXT NOT NULL DEFAULT '',
        drive_letter TEXT NOT NULL DEFAULT '',
        volume_label TEXT NOT NULL DEFAULT '',
        encryption_method TEXT NOT NULL DEFAULT '',
        conversion_status TEXT NOT NULL DEFAULT '',
        ciphertext_b64 TEXT NOT NULL,
        ciphertext_scheme TEXT NOT NULL,
        escrow_key_fingerprint TEXT NOT NULL,
        escrowed_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL DEFAULT '',
        superseded_at TEXT NOT NULL DEFAULT '',
        disclosed_at TEXT NOT NULL DEFAULT '',
        disclosed_by TEXT NOT NULL DEFAULT '',
        disclosure_count INTEGER NOT NULL DEFAULT 0,
        rotation_state TEXT NOT NULL DEFAULT ''
    )
    """,
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_bitlocker_recovery_keys_identity ON bitlocker_recovery_keys(endpoint_identity, protector_guid)",
]

# Seed rows for capability_catalog: (capability, default_risk_tier, escape_hatch).
# SecureBoot.Verify is detection-only, so it is seeded but not wired to any remediation capability.
CAPABILITY_CATALOG_SEED_ROWS = [
    ("Package.Ensure", "low", 0),
    ("Service.Ensure", "low", 0),
    ("BitLocker.Ensure", "medium", 0),
    ("SecureBoot.Verify", "low", 0),
    # The gated raw-script fallback: always high risk, never a default choice.
    ("Script.Run", "high", 1),
    # High risk for a different reason than Script.Run: not an escape hatch
    # (escape_hatch 0, because its arguments are specific and validated) but
    # the only capability whose failure mode is hardware that will not boot.
    ("Firmware.Update", "high", 0),
    # Typed, catalogue-driven capabilities: the broker fixes what each can touch
    # (a named setting, a firewall profile, the local Administrators group) and
    # validates every signed argument, so none is an escape hatch. Setting.Ensure
    # and Firewall.Ensure change security posture, hence medium.
    ("Setting.Ensure", "medium", 0),
    ("Firewall.Ensure", "medium", 0),
    ("LocalAdmin.Audit", "low", 0),
]

# Columns added to vulnerability_details after its initial release. CREATE TABLE IF NOT EXISTS above is a no-op on an
# existing database, so these are added by an idempotent ALTER TABLE. (column_name, column_ddl_type) pairs.
VULNERABILITY_DETAILS_ADDED_COLUMNS = [
    ("severity_label", "TEXT"),
    ("severity_score", "REAL"),
    ("fixed_versions_json", "TEXT"),
]

# Signed exclusion list of a Conform policy, stored as its canonical JSON text (NULL when the policy has none).
DESIRED_STATE_POLICIES_ADDED_COLUMNS = [
    ("exclude_json", "TEXT"),
]

# Same idempotent-migration pattern for vulnerability_findings; candidate versions are per (endpoint, package).
VULNERABILITY_FINDINGS_ADDED_COLUMNS = [
    ("candidate_version", "TEXT"),
    ("fixed_version", "TEXT"),
]

# The identity the engine resolved for each software product, and why. identity_status is one of: curated (an administrator's
# row), auto (resolved by the engine), candidate (a lookup could not finish and is being retried), unmapped (looked for and not
# found, rechecked later), excluded (not an application with its own vulnerability feed), no-version (the agent reported no
# version and none could be read from the name). identity_cause and identity_next_action are plain language for the console.
SOFTWARE_PRODUCTS_ADDED_COLUMNS = [
    ("publisher", "TEXT NOT NULL DEFAULT ''"),
    ("identity_source", "TEXT NOT NULL DEFAULT ''"),
    ("identity_confidence", "REAL"),
    ("identity_best_guess", "TEXT NOT NULL DEFAULT ''"),
    ("identity_cause", "TEXT NOT NULL DEFAULT ''"),
    ("identity_next_action", "TEXT NOT NULL DEFAULT ''"),
    ("identity_attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("identity_next_attempt_at", "TEXT NOT NULL DEFAULT ''"),
    ("catalogue_id", "TEXT NOT NULL DEFAULT ''"),
]

# conformance_history.open_cases: open Conform cases on that day. Nullable on purpose: rows written before this column
# existed, and days when the count could not be read, are NULL ("no data"), never 0.
CONFORMANCE_HISTORY_ADDED_COLUMNS = [
    ("open_cases", "INTEGER"),
]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def get_db_path(paths: Dict[str, Path]) -> Path:
    return Path(paths["data_dir"]) / DB_FILENAME


def read_json_document(paths: Dict[str, Path], name: str, default: Any = None) -> Any:
    """Read a whole-JSON operational document (users/endpoints/tokens/jobs)
    from the encrypted datastore. Returns `default` if absent or unparseable,
    matching the on-disk read_json it replaces."""
    with get_connection(paths) as conn:
        row = conn.execute("SELECT content FROM json_documents WHERE name = ?", (name,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["content"])
    except Exception:
        return default


def read_json_document_raw(paths: Dict[str, Path], name: str) -> Optional[str]:
    """The stored text of a whole-JSON document, unparsed, or None if absent.
    Lets a caller that only needs to know whether the document changed compare
    text instead of paying json.loads on every read."""
    with get_connection(paths) as conn:
        row = conn.execute("SELECT content FROM json_documents WHERE name = ?", (name,)).fetchone()
    if row is None:
        return None
    content = row["content"]
    return content if isinstance(content, str) else None


def write_json_document(paths: Dict[str, Path], name: str, obj: Any) -> None:
    """Upsert a whole-JSON operational document into the encrypted datastore.
    Atomic via SQLite's own transaction (get_connection's `with conn`), so a
    store is never left half-written the way a torn file write could."""
    content = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO json_documents(name, content, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET content=excluded.content, updated_at=excluded.updated_at",
            (name, content, now_iso()),
        )


def json_document_exists(paths: Dict[str, Path], name: str) -> bool:
    with get_connection(paths) as conn:
        return conn.execute("SELECT 1 FROM json_documents WHERE name = ?", (name,)).fetchone() is not None


def delete_json_document(paths: Dict[str, Path], name: str) -> None:
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM json_documents WHERE name = ?", (name,))


def get_datastore_key_path(paths: Dict[str, Path]) -> Path:
    """The datastore key file path; paths["datastore_key_file"] overrides the default /etc/... location."""
    return Path(paths.get("datastore_key_file") or DEFAULT_DATASTORE_KEY_FILE)


def _tighten_existing_key_file(path: Path) -> None:
    """Bring an already-existing datastore key file down to 0600 if looser.

    ensure_datastore_encryption_key() only writes the key when it is missing, so a key file that is
    already present with a looser mode is tightened here on every start.
    """
    secure_files.tighten_existing_file(path, secure_files.OWNER_ONLY_FILE_MODE)


def _create_key_file_if_absent(path: Path, hex_key: str) -> None:
    """Publish `hex_key` at `path` only if nothing is there yet.

    First-writer-wins: ensure_datastore_encryption_key() is reached from get_connection(), so on a first run
    several request threads find the key missing at once. Each generates a different random key, and with
    replace semantics the last writer's would land on disk while the database may already have been created
    under an earlier one, leaving the datastore unopenable. See endpointops_secure_files.
    """
    secure_files.publish_first_writer_wins(
        path, hex_key.encode("utf-8"),
        secure_files.OWNER_ONLY_FILE_MODE,
        secure_files.OWNER_ONLY_DIR_MODE,
    )


def _write_key_file_atomic(path: Path, hex_key: str) -> None:
    """Replace whatever is at `path` with `hex_key`, atomically.

    Replace semantics, unlike _create_key_file_if_absent above: every caller (rotate_datastore_key()
    committing a new key, the `.rotating` marker it writes first, and recover_interrupted_key_rotation()
    finishing a rotation) overwrites a key that already exists.
    """
    secure_files.publish_replacing(
        path, hex_key.encode("utf-8"),
        secure_files.OWNER_ONLY_FILE_MODE,
        secure_files.OWNER_ONLY_DIR_MODE,
    )


def _pending_rotation_key_path(key_path: Path) -> Path:
    return key_path.with_name(key_path.name + ".rotating")


def _db_opens_with_key(db_path: Path, key_hex: str) -> bool:
    if not db_path.exists():
        return False
    try:
        conn = sqlite3.connect(str(db_path), timeout=30)
        try:
            conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")
            conn.execute("SELECT count(*) FROM sqlite_master")
        finally:
            conn.close()
        return True
    except Exception:
        return False


def recover_interrupted_key_rotation(paths: Dict[str, Path]) -> None:
    """Completes (or discards) a rotate_datastore_key() call interrupted
    between the PRAGMA rekey and persisting the new key file.

    PRAGMA rekey rewrites the on-disk database in place as part of that one
    statement, so by the time it returns the DB is already encrypted with the new key. A crash between that
    point and _write_key_file_atomic() would leave the key file holding the old key, which no longer opens
    the database.

    rotate_datastore_key() durably persists the candidate new key to a
    `.rotating` sibling file before touching the database. This function, called at the start of every
    ensure_datastore_encryption_key(), uses that file to determine what happened on disk:
      * No .rotating file: nothing to recover.
      * The current key file's key still opens the DB: the crash happened
        before or during PRAGMA rekey, which never took effect on disk (or
        SQLite/SQLCipher rolled it back). The candidate key was never
        applied -- discard the stale .rotating file and keep going.
      * The .rotating file's key opens the DB (and the current key does
        not): PRAGMA rekey completed on disk, but the key-file swap never
        ran. Promote the candidate key to be the real key file -- this
        completes the rotation with no data loss and no lock-out.
      * Neither key opens the DB: a genuinely unknown state. Fails loudly
        with both candidate key paths named, rather than guessing.
    """
    key_path = get_datastore_key_path(paths)
    pending_path = _pending_rotation_key_path(key_path)
    if not pending_path.exists():
        return
    db_path = get_db_path(paths)
    pending_key_hex = pending_path.read_text(encoding="utf-8").strip()
    current_key_hex = key_path.read_text(encoding="utf-8").strip() if key_path.exists() else None

    if current_key_hex is not None and _db_opens_with_key(db_path, current_key_hex):
        pending_path.unlink(missing_ok=True)
        return
    if _db_opens_with_key(db_path, pending_key_hex):
        _write_key_file_atomic(key_path, pending_key_hex)
        pending_path.unlink(missing_ok=True)
        return
    raise RuntimeError(
        f"An interrupted datastore key rotation could not be automatically recovered: "
        f"neither the current key file ({key_path}) nor the pending rotation key "
        f"({pending_path}) opens the database at {db_path}. Manual investigation is "
        f"required before the webapp can safely start."
    )


def ensure_datastore_encryption_key(paths: Dict[str, Path]) -> str:
    """Returns the SQLCipher raw-key hex string (64 hex chars = 32 bytes),
    generating and persisting a new random one on first use."""
    recover_interrupted_key_rotation(paths)
    path = get_datastore_key_path(paths)
    if not path.exists():
        _create_key_file_if_absent(path, secrets.token_hex(32))
    else:
        # Tighten the mode of a key file that is still permissive.
        _tighten_existing_key_file(path)
    return path.read_text(encoding="utf-8").strip()


def rotate_datastore_key(paths: Dict[str, Path]) -> None:
    """In-place SQLCipher rekey: durably persists the candidate new key to a
    recoverable `.rotating` sibling file *before* touching the database (see
    recover_interrupted_key_rotation()'s docstring for why -- PRAGMA rekey
    takes effect on disk immediately), then opens with the current
    key, PRAGMA rekeys to that same freshly generated one, verifies the DB
    reopens correctly with the new key, and only then atomically replaces
    the real key file and removes the `.rotating` marker.

    Must run as the webapp's own service account, not root: whoever
    creates the replacement key file becomes its owner, and the file is
    mode 0600 (owner-only). Running this as root would silently lock the
    actual running webapp process out of its own key on the next restart.
    Refuses to proceed if the existing key file's owner doesn't match the
    current process, rather than a name-based check tied to one
    particular account name.
    """
    key_path = get_datastore_key_path(paths)
    if key_path.exists() and hasattr(os, "getuid"):
        existing_uid = key_path.stat().st_uid
        if existing_uid != os.getuid():
            raise PermissionError(
                f"Refusing to rotate {key_path}: it is owned by uid {existing_uid}, "
                f"not the current process's uid {os.getuid()}. Run this as the same "
                f"account the webapp service runs as (e.g. `sudo -u endpointops ...`), "
                f"not as root -- otherwise the running webapp would be locked out of "
                f"its own key on the next restart."
            )
    old_key_hex = ensure_datastore_encryption_key(paths)
    new_key_hex = secrets.token_hex(32)
    pending_path = _pending_rotation_key_path(key_path)
    _write_key_file_atomic(pending_path, new_key_hex)

    db_path = get_db_path(paths)
    conn = sqlite3.connect(str(db_path), timeout=30)
    try:
        conn.execute(f"PRAGMA key = \"x'{old_key_hex}'\"")
        conn.execute(f"PRAGMA rekey = \"x'{new_key_hex}'\"")
    finally:
        conn.close()

    verify = sqlite3.connect(str(db_path), timeout=30)
    try:
        verify.execute(f"PRAGMA key = \"x'{new_key_hex}'\"")
        verify.execute("SELECT count(*) FROM sqlite_master")
    finally:
        verify.close()

    _write_key_file_atomic(key_path, new_key_hex)
    pending_path.unlink(missing_ok=True)


# One thread inside the SQLCipher extension at a time.
# close() and dealloc call sqlite3_close_v2 without releasing the GIL, so a close blocked on a lock held by a thread that needs the GIL
# would freeze the interpreter, and SQLite's busy timeout does not bound that. Serialising entry removes concurrent use of the extension.
#
# RLock, not Lock: a few call paths take a connection while already holding one on the same thread.
_CONNECTION_LOCK = threading.RLock()


@contextmanager
def get_connection(paths: Dict[str, Path]) -> Iterator[sqlite3.Connection]:
    with _CONNECTION_LOCK:
        with _open_connection(paths) as conn:
            yield conn


@contextmanager
def _open_connection(paths: Dict[str, Path]) -> Iterator[sqlite3.Connection]:
    db_path = get_db_path(paths)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    key_hex = ensure_datastore_encryption_key(paths)
    conn = sqlite3.connect(str(db_path), timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        with conn:
            yield conn
    finally:
        conn.close()


def _add_column_tolerating_a_concurrent_add(conn, table: str, column_name: str, column_type: str) -> None:
    """ALTER TABLE ADD COLUMN, treating "someone else just added it" as done.

    The other statements in ensure_schema() are idempotent CREATE TABLE/INDEX IF NOT EXISTS statements; these
    ALTERs are guarded only by a PRAGMA table_info() read. In practice concurrent callers serialize first:
    ensure_schema() executes its CREATE statements before the PRAGMA read, and those writes make Python's
    sqlite3 issue BEGIN, so the loser's PRAGMA runs after the winner committed and the ALTER is skipped.
    This wrapper is defense in depth should that ordering change.

    Only the "duplicate column name" error is swallowed; any other OperationalError propagates.

    `table`, `column_name` and `column_type` are interpolated into the SQL because ALTER TABLE will not take
    bound parameters for identifiers. They come from this module's own *_ADDED_COLUMNS constants, never from
    a request.
    """
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column_name} {column_type}")
    except sqlite3.OperationalError as exc:
        if "duplicate column name" not in str(exc).lower():
            raise


def ensure_schema(paths: Dict[str, Path]) -> None:
    with get_connection(paths) as conn:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        existing_columns = {row["name"] for row in conn.execute("PRAGMA table_info(vulnerability_details)").fetchall()}
        for column_name, column_type in VULNERABILITY_DETAILS_ADDED_COLUMNS:
            if column_name not in existing_columns:
                _add_column_tolerating_a_concurrent_add(conn, "vulnerability_details", column_name, column_type)
        existing_findings_columns = {row["name"] for row in conn.execute("PRAGMA table_info(vulnerability_findings)").fetchall()}
        for column_name, column_type in VULNERABILITY_FINDINGS_ADDED_COLUMNS:
            if column_name not in existing_findings_columns:
                _add_column_tolerating_a_concurrent_add(conn, "vulnerability_findings", column_name, column_type)
        existing_software_columns = {row["name"] for row in conn.execute("PRAGMA table_info(software_products)").fetchall()}
        for column_name, column_type in SOFTWARE_PRODUCTS_ADDED_COLUMNS:
            if column_name not in existing_software_columns:
                _add_column_tolerating_a_concurrent_add(conn, "software_products", column_name, column_type)
        existing_policy_columns = {row["name"] for row in conn.execute("PRAGMA table_info(desired_state_policies)").fetchall()}
        for column_name, column_type in DESIRED_STATE_POLICIES_ADDED_COLUMNS:
            if column_name not in existing_policy_columns:
                _add_column_tolerating_a_concurrent_add(conn, "desired_state_policies", column_name, column_type)
        existing_conf_columns = {row["name"] for row in conn.execute("PRAGMA table_info(conformance_history)").fetchall()}
        for column_name, column_type in CONFORMANCE_HISTORY_ADDED_COLUMNS:
            if column_name not in existing_conf_columns:
                _add_column_tolerating_a_concurrent_add(conn, "conformance_history", column_name, column_type)
        # INSERT OR IGNORE, not upsert: an edited risk tier on a seeded row is never reset to the default on restart.
        for capability, default_risk_tier, escape_hatch in CAPABILITY_CATALOG_SEED_ROWS:
            conn.execute(
                "INSERT OR IGNORE INTO capability_catalog(capability, default_risk_tier, escape_hatch) VALUES(?,?,?)",
                (capability, default_risk_tier, escape_hatch),
            )


def _opens_with_key(db_path: Path, key_hex: str) -> bool:
    conn = sqlite3.connect(str(db_path), timeout=30)
    try:
        conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")
        conn.execute("SELECT count(*) FROM sqlite_master")
        return True
    except Exception:
        return False
    finally:
        conn.close()


# Dropped into DataDir by a restore whose archive carried a plaintext datastore export. Tells migrate_plaintext_datastore_if_needed
# the plaintext file came from a backup, so it does not retain a pre-encryption copy.
RESTORED_EXPORT_MARKER_FILENAME = ".datastore-plaintext-export"


def restored_export_marker_path(paths: Dict[str, Path]) -> Path:
    return Path(paths["data_dir"]) / RESTORED_EXPORT_MARKER_FILENAME


def export_datastore_plaintext(paths: Dict[str, Path], dest_path: Path) -> Dict[str, int]:
    """Write the datastore's contents to `dest_path` as a plaintext SQLite
    file and return per-table row counts.

    This exists so a backup archive can be restored onto a host that has never
    run EndpointOps. The archive cannot contain the SQLCipher datastore key --
    that key lives in the root-only /etc/endpointops-privileged tier which
    build_backup_archive deliberately excludes -- so an archive carrying the
    raw encrypted .db file is undecryptable anywhere but the host that made it.
    Exporting the contents instead makes the archive portable by construction,
    and the key never leaves the host.

    The plaintext file is not an exposure downgrade in itself: it is written
    owner-only, inside DataDir, on a host that already holds the key able to
    decrypt the database it came from. It is the *archive* that carries it off
    the box, and that is encrypted under the operator's backup passphrase.

    Row counts are returned for the caller to record, so a restore can prove it
    adopted the whole datastore rather than a truncated copy.
    """
    db_path = get_db_path(paths)
    if not db_path.exists():
        return {}
    key_hex = ensure_datastore_encryption_key(paths)
    dest_path = Path(dest_path)
    dest_path.unlink(missing_ok=True)
    counts: Dict[str, int] = {}
    conn = sqlite3.connect(str(db_path), timeout=30)
    try:
        conn.execute(f"PRAGMA key = \"x'{key_hex}'\"")
        # KEY '' attaches an unencrypted database; sqlcipher_export then writes the full schema and contents into it.
        conn.execute("ATTACH DATABASE ? AS plaintext KEY ''", (str(dest_path),))
        conn.execute("SELECT sqlcipher_export('plaintext')")
        conn.execute("DETACH DATABASE plaintext")
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall():
            counts[row[0]] = conn.execute(f"SELECT COUNT(*) FROM {row[0]}").fetchone()[0]
    finally:
        conn.close()
    try:
        dest_path.chmod(0o600)
    except (PermissionError, FileNotFoundError):
        pass

    verify_export_row_counts(dest_path, counts)
    return counts


def verify_export_row_counts(export_path: Path, expected_counts: Dict[str, int]) -> None:
    """Confirm a plaintext export opens and agrees row for row with the
    datastore it came from. Split out from export_datastore_plaintext so the
    guard itself is testable: an archive built from a silently short export is
    worse than a failed backup, because the shortfall only surfaces when the
    archive is the last copy left."""
    verify = sqlite3.connect(str(export_path), timeout=30)
    try:
        for table, expected in expected_counts.items():
            actual = verify.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if actual != expected:
                raise RuntimeError(
                    f"Datastore export aborted: table '{table}' held {expected} rows in the "
                    f"datastore but {actual} in the export."
                )
    finally:
        verify.close()


def migrate_plaintext_datastore_if_needed(paths: Dict[str, Path]) -> None:
    """One-time, automatic upgrade path: if endpointops.db already exists
    as a legacy plaintext SQLite file (pre-encryption), re-encrypt it via
    SQLCipher's sqlcipher_export(), verify every table's row count
    matches before touching the original, then swap it in. No-ops on a
    fresh install (nothing to migrate yet) or on every restart after the
    first (already encrypted with the current key)."""
    db_path = get_db_path(paths)
    if not db_path.exists():
        return
    key_hex = ensure_datastore_encryption_key(paths)
    if _opens_with_key(db_path, key_hex):
        return

    plain_counts: Dict[str, int] = {}
    src = sqlite3.connect(str(db_path), timeout=30)
    tmp_encrypted = db_path.with_name(f"{db_path.name}.{os.getpid()}.encrypting.tmp")
    try:
        tables = [r[0] for r in src.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()]
        for table in tables:
            plain_counts[table] = src.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        tmp_encrypted.unlink(missing_ok=True)
        src.execute(f"ATTACH DATABASE ? AS encrypted KEY \"x'{key_hex}'\"", (str(tmp_encrypted),))
        src.execute("SELECT sqlcipher_export('encrypted')")
        src.execute("DETACH DATABASE encrypted")
    finally:
        src.close()

    dst = sqlite3.connect(str(tmp_encrypted), timeout=30)
    try:
        dst.execute(f"PRAGMA key = \"x'{key_hex}'\"")
        for table, expected in plain_counts.items():
            actual = dst.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if actual != expected:
                dst.close()
                tmp_encrypted.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Datastore encryption migration aborted: table '{table}' had "
                    f"{expected} rows in the original plaintext DB but {actual} after "
                    f"export -- the original plaintext file was left untouched."
                )
    finally:
        try:
            dst.close()
        except Exception:
            pass

    backup_path = db_path.with_name(f"{db_path.name}.pre-encryption-backup")
    os.replace(db_path, backup_path)
    try:
        backup_path.chmod(0o600)
    except PermissionError:
        pass
    # Move aside legacy plaintext WAL/SHM sidecars so they are never merged against the new encrypted DB.
    for suffix in ("-wal", "-shm"):
        sidecar = db_path.with_name(db_path.name + suffix)
        if sidecar.exists():
            sidecar.unlink()
    os.replace(tmp_encrypted, db_path)
    try:
        db_path.chmod(0o640)
    except PermissionError:
        pass

    # The pre-encryption copy is kept only for a legacy upgrade, where it is the sole copy of the data. A plaintext database from a backup
    # archive is removed instead: the archive remains the operator's copy, and a decrypted duplicate would be an exposure.
    # The encrypted database has already been verified table by table.
    marker = restored_export_marker_path(paths)
    if marker.exists():
        backup_path.unlink(missing_ok=True)
        marker.unlink(missing_ok=True)


def pre_encryption_backup_path(paths: Dict[str, Path]) -> Path:
    """Where migrate_plaintext_datastore_if_needed leaves the pre-encryption
    copy on the legacy upgrade path."""
    db_path = get_db_path(paths)
    return db_path.with_name(f"{db_path.name}.pre-encryption-backup")


def pre_encryption_backup_notice(paths: Dict[str, Path]) -> Optional[str]:
    """One line about a retained pre-encryption datastore copy, or None.

    The SQLCipher key file sits in the same DataDir tier, owned by the same service account at mode 0600,
    so the retained copy gives no access beyond what the key file already does. It is excluded from archives
    by `build_backup_archive`'s `excluded_files`.

    It is retained rather than deleted because on the legacy upgrade path it is the only remaining copy of
    the pre-migration data; this notice makes it visible. A plaintext database that arrived from a backup
    archive is deleted after re-encryption is verified (the restored-export marker path), since the archive
    is still the operator's copy.
    """
    backup_path = pre_encryption_backup_path(paths)
    try:
        if not backup_path.exists():
            return None
        size_mb = backup_path.stat().st_size / (1024 * 1024)
    except OSError:
        return None
    return (
        f"A pre-encryption datastore copy is still present at {backup_path} ({size_mb:.1f} MB). "
        f"It is the plaintext database from this host's one-time encryption migration, kept "
        f"owner-only as the safety net for that upgrade, and it is excluded from backup "
        f"archives. Nothing removes it automatically, because on the legacy upgrade path it is "
        f"the only remaining copy of the pre-migration data. Delete it once you are satisfied "
        f"the encrypted datastore is complete."
    )


def init_datastore(paths: Dict[str, Path]) -> None:
    migrate_plaintext_datastore_if_needed(paths)
    ensure_schema(paths)
    try:
        get_db_path(paths).chmod(0o640)
    except (PermissionError, FileNotFoundError):
        pass


# Columns a caller may read without being authorized to reveal a key. The
# ciphertext is deliberately absent: anything that lists or searches escrow
# records goes through this set, so a listing path cannot leak key material by
# accident even if it forgets to filter its own output.
BITLOCKER_ESCROW_METADATA_COLUMNS = (
    "endpoint_identity", "protector_guid", "volume_guid", "drive_letter",
    "volume_label", "encryption_method", "conversion_status",
    "ciphertext_scheme", "escrow_key_fingerprint", "escrowed_at",
    "last_seen_at", "superseded_at", "disclosed_at", "disclosed_by",
    "disclosure_count", "rotation_state",
)


def record_bitlocker_recovery_key(
    paths: Dict[str, Path],
    endpoint_identity: str,
    protector_guid: str,
    ciphertext_b64: str,
    ciphertext_scheme: str,
    escrow_key_fingerprint: str,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """Store or refresh one sealed recovery key. Returns "created", "refreshed"
    or "unchanged".

    Re-submission is expected rather than exceptional: an endpoint re-reports
    its protectors on a schedule, and each sealing produces different
    ciphertext because the envelope uses a fresh ephemeral key. So the
    ciphertext is replaced on re-submission, while the disclosure history is
    never touched -- an endpoint must not be able to clear the record that one
    of its keys was revealed, and the rotation that disclosure triggered is not
    the endpoint's to cancel either.
    """
    meta = metadata or {}
    now = now_iso()
    with get_connection(paths) as conn:
        existing = conn.execute(
            "SELECT ciphertext_b64 FROM bitlocker_recovery_keys "
            "WHERE endpoint_identity = ? AND protector_guid = ?",
            (str(endpoint_identity), str(protector_guid)),
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO bitlocker_recovery_keys ("
                "endpoint_identity, protector_guid, volume_guid, drive_letter, volume_label, "
                "encryption_method, conversion_status, ciphertext_b64, ciphertext_scheme, "
                "escrow_key_fingerprint, escrowed_at, last_seen_at"
                ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    str(endpoint_identity), str(protector_guid),
                    str(meta.get("VolumeGuid") or ""), str(meta.get("DriveLetter") or ""),
                    str(meta.get("VolumeLabel") or ""), str(meta.get("EncryptionMethod") or ""),
                    str(meta.get("ConversionStatus") or ""), str(ciphertext_b64),
                    str(ciphertext_scheme), str(escrow_key_fingerprint), now, now,
                ),
            )
            return "created"
        # disclosed_at, disclosed_by, disclosure_count and rotation_state are
        # deliberately absent from this UPDATE.
        conn.execute(
            "UPDATE bitlocker_recovery_keys SET volume_guid = ?, drive_letter = ?, "
            "volume_label = ?, encryption_method = ?, conversion_status = ?, "
            "ciphertext_b64 = ?, ciphertext_scheme = ?, escrow_key_fingerprint = ?, "
            "last_seen_at = ? WHERE endpoint_identity = ? AND protector_guid = ?",
            (
                str(meta.get("VolumeGuid") or ""), str(meta.get("DriveLetter") or ""),
                str(meta.get("VolumeLabel") or ""), str(meta.get("EncryptionMethod") or ""),
                str(meta.get("ConversionStatus") or ""), str(ciphertext_b64),
                str(ciphertext_scheme), str(escrow_key_fingerprint), now,
                str(endpoint_identity), str(protector_guid),
            ),
        )
        return "unchanged" if existing[0] == str(ciphertext_b64) else "refreshed"


def list_bitlocker_recovery_keys(paths: Dict[str, Path], endpoint_identity: str = "") -> List[Dict[str, Any]]:
    """Escrow records as metadata only -- never the ciphertext. This is what a
    fleet view and an audit view both read."""
    columns = ", ".join(BITLOCKER_ESCROW_METADATA_COLUMNS)
    with get_connection(paths) as conn:
        if endpoint_identity:
            rows = conn.execute(
                "SELECT " + columns + " FROM bitlocker_recovery_keys "
                "WHERE endpoint_identity = ? ORDER BY drive_letter, escrowed_at",
                (str(endpoint_identity),),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT " + columns + " FROM bitlocker_recovery_keys "
                "ORDER BY endpoint_identity, drive_letter"
            ).fetchall()
    return [dict(zip(BITLOCKER_ESCROW_METADATA_COLUMNS, row)) for row in rows]


def get_sealed_bitlocker_recovery_key(
    paths: Dict[str, Path], endpoint_identity: str, protector_guid: str
) -> Optional[Dict[str, Any]]:
    """The only function that returns escrow ciphertext, named so that every
    call site is obvious in review. Everything else reads through
    list_bitlocker_recovery_keys, which structurally cannot return key
    material."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT ciphertext_b64, ciphertext_scheme, escrow_key_fingerprint, "
            "protector_guid, endpoint_identity, drive_letter "
            "FROM bitlocker_recovery_keys WHERE endpoint_identity = ? AND protector_guid = ?",
            (str(endpoint_identity), str(protector_guid)),
        ).fetchone()
    if row is None:
        return None
    return {
        "CiphertextB64": row[0], "CiphertextScheme": row[1],
        "EscrowKeyFingerprint": row[2], "ProtectorGuid": row[3],
        "EndpointIdentity": row[4], "DriveLetter": row[5],
    }


def record_bitlocker_key_disclosure(
    paths: Dict[str, Path], endpoint_identity: str, protector_guid: str, username: str
) -> None:
    """Mark a key as revealed to a named operator and queue its replacement.

    A recovery password read out to a human is spent: it remains valid on that
    volume indefinitely unless the protector is replaced. Recording the
    disclosure and setting the rotation state in the same statement is what
    makes the follow-up structural rather than something someone remembers.
    """
    with get_connection(paths) as conn:
        conn.execute(
            "UPDATE bitlocker_recovery_keys SET disclosed_at = ?, disclosed_by = ?, "
            "disclosure_count = disclosure_count + 1, rotation_state = 'pending' "
            "WHERE endpoint_identity = ? AND protector_guid = ?",
            (now_iso(), str(username), str(endpoint_identity), str(protector_guid)),
        )


def mark_bitlocker_key_superseded(
    paths: Dict[str, Path], endpoint_identity: str, protector_guid: str
) -> None:
    """Retire a protector that is no longer on the volume.

    Deliberately not a DELETE. A superseded row is the evidence that a
    disclosed key was actually replaced, and discarding it would discard the
    only record that the rotation ever completed.
    """
    with get_connection(paths) as conn:
        conn.execute(
            "UPDATE bitlocker_recovery_keys SET superseded_at = ?, rotation_state = 'rotated' "
            "WHERE endpoint_identity = ? AND protector_guid = ? AND superseded_at = ''",
            (now_iso(), str(endpoint_identity), str(protector_guid)),
        )


def checkpoint_for_backup(paths: Dict[str, Path]) -> None:
    """Merge the WAL into the main DB file and truncate it before a plain
    file copy (as build_backup_archive does) -- without this, a backup
    taken mid-write could capture the main .db file without the WAL
    contents that complete it, an inconsistent snapshot."""
    if not get_db_path(paths).exists():
        return
    with get_connection(paths) as conn:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")


def record_update_events(paths: Dict[str, Path], run_id: str, endpoint_identity: str, platform: str, events: List[Dict[str, Any]]) -> None:
    if not events:
        return
    occurred_at = now_iso()
    rows = [
        (
            str(run_id or ""),
            str(endpoint_identity or ""),
            str(platform or ""),
            str(e.get("Id") or e.get("PackageId") or "").strip(),
            str(e.get("Name") or e.get("PackageName") or "").strip(),
            str(e.get("FromVersion") or e.get("InstalledVersion") or "").strip(),
            str(e.get("ToVersion") or e.get("AvailableVersion") or "").strip(),
            str(e.get("Result") or "updated").strip(),
            occurred_at,
        )
        for e in events
        if isinstance(e, dict) and (e.get("Id") or e.get("PackageId"))
    ]
    if not rows:
        return
    with get_connection(paths) as conn:
        conn.executemany(
            "INSERT OR IGNORE INTO update_events (run_id, endpoint_identity, platform, package_id, package_name, from_version, to_version, result, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


# Treated as success; everything else counts as a failure. A positive allowlist: an unrecognised result is a package action that did not
# demonstrably work and must not be reported as succeeded. Windows sends 'Success'; the Linux and macOS paths default to 'updated'.
UPDATE_EVENT_SUCCESS_RESULTS = ("success", "succeeded", "ok", "installed", "updated", "upgraded")


def query_update_event_daily_counts(paths: Dict[str, Path], days: int = 14) -> List[Dict[str, Any]]:
    """Per-day succeeded/failed package-action counts, oldest-first, for Core's
    Overview panel.

    Aggregated from update_events rather than from a separate daily rollup
    table on purpose: that log already carries occurred_at and result for
    every action, so a snapshot table would be a duplicate of it that can
    drift from its own source. Days with no events are simply absent -- the
    caller fills the gaps, because only the caller knows what window it is
    drawing.

    Grouped on substr(occurred_at, 1, 10), i.e. the local-time date already
    baked into the stored ISO string by now_iso(), so a day here means the
    same day the rest of the UI shows rather than a UTC day that straddles
    two of them."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).astimezone().isoformat(timespec="seconds")
    placeholders = ",".join("?" for _ in UPDATE_EVENT_SUCCESS_RESULTS)
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"""
            SELECT substr(occurred_at, 1, 10) AS day,
                   SUM(CASE WHEN lower(result) IN ({placeholders}) THEN 1 ELSE 0 END) AS succeeded,
                   SUM(CASE WHEN lower(result) IN ({placeholders}) THEN 0 ELSE 1 END) AS failed,
                   COUNT(*) AS total
            FROM update_events
            WHERE occurred_at >= ?
            GROUP BY day
            ORDER BY day ASC
            """,
            (*UPDATE_EVENT_SUCCESS_RESULTS, *UPDATE_EVENT_SUCCESS_RESULTS, cutoff),
        ).fetchall()
        return [dict(r) for r in rows]


def query_update_event_totals(paths: Dict[str, Path], days: int = 7) -> Dict[str, Any]:
    """Fleet-wide succeeded/failed totals and distinct reach over the window.
    Same allowlist and the same source as query_update_event_daily_counts(),
    so the summary row and the chart beside it can never disagree."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).astimezone().isoformat(timespec="seconds")
    placeholders = ",".join("?" for _ in UPDATE_EVENT_SUCCESS_RESULTS)
    with get_connection(paths) as conn:
        row = conn.execute(
            f"""
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN lower(result) IN ({placeholders}) THEN 1 ELSE 0 END) AS succeeded,
                   SUM(CASE WHEN lower(result) IN ({placeholders}) THEN 0 ELSE 1 END) AS failed,
                   COUNT(DISTINCT endpoint_identity) AS endpoints,
                   COUNT(DISTINCT package_id) AS packages
            FROM update_events
            WHERE occurred_at >= ?
            """,
            (*UPDATE_EVENT_SUCCESS_RESULTS, *UPDATE_EVENT_SUCCESS_RESULTS, cutoff),
        ).fetchone()
        d = dict(row) if row else {}
        return {k: int(d.get(k) or 0) for k in ("total", "succeeded", "failed", "endpoints", "packages")}


def query_update_events(paths: Dict[str, Path], endpoint_identity: Optional[str] = None, package_query: Optional[str] = None, since: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    clauses = []
    params: List[Any] = []
    if endpoint_identity:
        clauses.append("endpoint_identity = ?")
        params.append(endpoint_identity)
    if package_query:
        clauses.append("(package_id LIKE ? OR package_name LIKE ?)")
        like = f"%{package_query}%"
        params.extend([like, like])
    if since:
        clauses.append("occurred_at >= ?")
        params.append(since)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(5000, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"SELECT run_id, endpoint_identity, platform, package_id, package_name, from_version, to_version, result, occurred_at "
            f"FROM update_events {where} ORDER BY occurred_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def _utc_text(delta_minutes: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=delta_minutes)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


# A hold stops a policy being served while it is cancelled, or while it is held and (second-approver mode, or the
# cooling-off period has not ended). The hold belongs to one version: a newer version of the policy gets its own.
_HELD_NOW_SQL = (
    "SELECT 1 FROM policy_holds h WHERE h.policy_id = desired_state_policies.id "
    "AND h.policy_version = desired_state_policies.version "
    "AND (h.state = 'cancelled' OR (h.state = 'held' AND NOT (h.mode = 'CoolingOff' AND h.release_at <= ?)))"
)


def hold_policy(paths: Dict[str, Path], policy_id: str, version: int, capability: str, held_by: str, mode: str, cooling_minutes: int) -> Dict[str, Any]:
    """Puts a stored policy on hold. Replaces any earlier hold of the policy (a new version is a new decision)."""
    release_at = _utc_text(int(cooling_minutes)) if mode == "CoolingOff" else None
    row = {"policy_id": policy_id, "policy_version": int(version), "capability": capability, "mode": mode, "held_by": held_by,
           "held_at": _utc_text(), "release_at": release_at, "state": "held", "closed_by": None, "closed_at": None}
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO policy_holds (policy_id, policy_version, capability, mode, held_by, held_at, release_at, state, closed_by, closed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(policy_id) DO UPDATE SET policy_version=excluded.policy_version, "
            "capability=excluded.capability, mode=excluded.mode, held_by=excluded.held_by, held_at=excluded.held_at, "
            "release_at=excluded.release_at, state='held', closed_by=NULL, closed_at=NULL",
            (row["policy_id"], row["policy_version"], row["capability"], row["mode"], row["held_by"], row["held_at"], row["release_at"], "held", None, None),
        )
    return row


def _hold_view(row) -> Dict[str, Any]:
    d = dict(row)
    now = _utc_text()
    d["effective"] = d["state"] == "cancelled" or (d["state"] == "held" and not (d["mode"] == "CoolingOff" and (d["release_at"] or "") <= now))
    return d


def list_policy_holds(paths: Dict[str, Path], open_only: bool = True) -> List[Dict[str, Any]]:
    """Holds with their current effect. open_only keeps the ones still stopping a policy or waiting to be released."""
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT * FROM policy_holds ORDER BY held_at DESC").fetchall()
    out = [_hold_view(r) for r in rows]
    if open_only:
        out = [h for h in out if h["state"] == "held" and h["effective"]]
    return out


def release_policy_hold(paths: Dict[str, Path], policy_id: str, by: str) -> bool:
    with get_connection(paths) as conn:
        cur = conn.execute("UPDATE policy_holds SET state='released', closed_by=?, closed_at=? WHERE policy_id=? AND state='held'", (by, _utc_text(), policy_id))
        return cur.rowcount > 0


def cancel_policy_hold(paths: Dict[str, Path], policy_id: str, by: str) -> bool:
    with get_connection(paths) as conn:
        cur = conn.execute("UPDATE policy_holds SET state='cancelled', closed_by=?, closed_at=? WHERE policy_id=? AND state='held'", (by, _utc_text(), policy_id))
        return cur.rowcount > 0


def list_enabled_desired_state_policies(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """All enabled desired_state_policies rows, unfiltered by scope/expiry/
    signature -- scope matching, expiry, and signature verification are the
    caller's job (EndpointOpsServer.handle_agent_reconcile), mirroring
    handle_agent_jobs' own in-memory scope match over its jobs list. This is
    a small, admin/CLI-curated table, not one that needs SQL-side filtering
    at fleet scale."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT id, version, scope_type, scope_value, capability, desired_args_json, risk_tier, "
            "maintenance_window_id, signature, signed_by_key_id, created_at, expires_at, enabled, exclude_json "
            "FROM desired_state_policies WHERE enabled = 1 AND NOT EXISTS (" + _HELD_NOW_SQL + ")",
            (_utc_text(),),
        ).fetchall()
        return [dict(r) for r in rows]


def list_all_desired_state_policies(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Every stored policy regardless of enabled state -- for the admin
    management UI, unlike list_enabled_desired_state_policies above (the
    reconcile loop's own read, which only ever wants enabled=1 rows)."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT id, version, scope_type, scope_value, capability, desired_args_json, risk_tier, "
            "maintenance_window_id, signature, signed_by_key_id, created_at, expires_at, enabled, exclude_json "
            "FROM desired_state_policies ORDER BY created_at DESC"
        ).fetchall()
        holds = {h["policy_id"]: h for h in (_hold_view(r) for r in conn.execute("SELECT * FROM policy_holds").fetchall())}
        out = []
        for r in rows:
            d = dict(r)
            entries, problem = _policy_signing().parse_exclusions(d.get("exclude_json"))
            if problem:
                d["exclude_problem"] = problem
            else:
                d["exclude"] = entries
            h = holds.get(d["id"])
            if h is not None and int(h["policy_version"]) != int(d["version"]):
                h = None
            d["hold"] = h
            d["held"] = bool(h and h["effective"])
            out.append(d)
        return out


def list_inflight_remediation_runs(paths: Dict[str, Path], limit: int = 500) -> List[Dict[str, Any]]:
    """Remediation runs that have been planned or handed to an endpoint and have not reported a result: the policy runs
    "in flight" right now. Read-only; feeds the operations strip."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT id, policy_id, policy_version, endpoint_identity, capability, state, attempt_count, started_at "
            "FROM remediation_runs WHERE state IN ('planned', 'dispatched') ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (max(1, min(int(limit), 2000)),),
        ).fetchall()
        return [dict(r) for r in rows]


def _policy_signing():
    import endpointops_policy_signing
    return endpointops_policy_signing


def _exclusion_json(policy: Dict[str, Any]) -> Optional[str]:
    signing = _policy_signing()
    entries, problem = signing.parse_exclusions(signing.policy_exclusion_source(policy))
    if problem:
        raise ValueError(f"Malformed policy: invalid exclusions: {problem}")
    if not entries:
        return None
    return signing.canonical_json_bytes(entries).decode("utf-8")


def upsert_desired_state_policy(paths: Dict[str, Path], policy: Dict[str, Any]) -> None:
    """Inserts a newly-submitted signed policy, or replaces an existing row
    with the same id IF the submitted version is strictly greater than what
    is already stored -- refuses a same-or-lower version, guarding against
    an admin accidentally re-submitting a stale signed policy file over a
    newer one already in place. A brand new id is always accepted regardless
    of its version number (there is nothing to compare against yet).
    Deliberately does not touch `enabled` on an update (only a fresh insert
    defaults it to 1) -- re-submitting a renewed/updated version of a policy
    an admin had deliberately disabled must not silently re-enable it.

    The version comparison is part of the write statement, not a SELECT before it, so two concurrent
    submissions cannot both pass the check: Python's sqlite3 only issues BEGIN ahead of a write, so a
    separate SELECT would run in autocommit and a stale read would not be detected. `ON CONFLICT ... WHERE
    excluded.version > desired_state_policies.version` makes the check and the write one statement, so the
    comparison is against the row as it is at write time and the loser changes nothing.
    """
    policy_id = str(policy["id"])
    version = int(policy["version"])
    with get_connection(paths) as conn:
        cur = conn.execute(
            "INSERT INTO desired_state_policies "
            "(id, version, scope_type, scope_value, capability, desired_args_json, risk_tier, "
            "maintenance_window_id, signature, signed_by_key_id, created_at, expires_at, enabled, exclude_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,1,?) "
            "ON CONFLICT(id) DO UPDATE SET version=excluded.version, scope_type=excluded.scope_type, "
            "scope_value=excluded.scope_value, capability=excluded.capability, "
            "desired_args_json=excluded.desired_args_json, risk_tier=excluded.risk_tier, "
            "maintenance_window_id=excluded.maintenance_window_id, signature=excluded.signature, "
            "signed_by_key_id=excluded.signed_by_key_id, created_at=excluded.created_at, "
            "expires_at=excluded.expires_at, exclude_json=excluded.exclude_json "
            "WHERE excluded.version > desired_state_policies.version",
            (
                policy_id, version, policy.get("scope_type"), policy.get("scope_value"), policy["capability"],
                policy["desired_args_json"], policy["risk_tier"], policy.get("maintenance_window_id"),
                policy["signature"], policy["signed_by_key_id"], policy["created_at"], policy.get("expires_at"),
                _exclusion_json(policy),
            ),
        )
        if cur.rowcount == 0:
            # Nothing was written, so the ON CONFLICT WHERE refused it. Read the stored version back inside the same transaction for the message.
            existing = conn.execute(
                "SELECT version FROM desired_state_policies WHERE id = ?", (policy_id,)
            ).fetchone()
            stored = existing["version"] if existing is not None else "unknown"
            raise ValueError(
                f"A policy with id '{policy_id}' already exists at version {stored} -- "
                f"submitted version {version} is not newer, refusing to overwrite it."
            )


def _library_row(row, with_body: bool) -> Dict[str, Any]:
    import base64
    d = {
        "id": row["id"], "version": int(row["version"]), "name": row["name"], "description": row["description"] or "",
        "interpreter": row["interpreter"], "sha256": row["sha256"], "params_schema": json.loads(row["params_schema_json"]),
        "risk_score": int(row["risk_score"]), "risk_band": row["risk_band"], "assessment": json.loads(row["assessment_json"]),
        "status": row["status"], "created_by": row["created_by"], "created_at": row["created_at"], "review_due": row["review_due"],
        "revoked_by": row["revoked_by"], "revoked_at": row["revoked_at"], "revoked_reason": row["revoked_reason"],
    }
    if with_body:
        d["body"] = base64.b64decode(row["body_base64"])
    return d


def add_script_library_entry(paths: Dict[str, Path], entry: Dict[str, Any]) -> int:
    """Stores a new library version and returns its number. The version is chosen
    inside the write transaction so two concurrent adds cannot share one. Adding a
    body identical to an active version of the same id is refused: it would only
    create two entries that mean the same thing."""
    import base64
    with get_connection(paths) as conn:
        dup = conn.execute(
            "SELECT version FROM script_library WHERE id = ? AND sha256 = ? AND status = 'active'",
            (entry["id"], entry["sha256"]),
        ).fetchone()
        if dup is not None:
            raise ValueError(f"This exact script is already in the library as '{entry['id']}' version {dup['version']}.")
        nxt = conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS v FROM script_library WHERE id = ?", (entry["id"],)).fetchone()["v"]
        conn.execute(
            "INSERT INTO script_library (id, version, name, description, interpreter, body_base64, sha256, params_schema_json, "
            "risk_score, risk_band, assessment_json, status, created_by, created_at, review_due) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,'active',?,?,?)",
            (entry["id"], nxt, entry["name"], entry.get("description") or "", entry["interpreter"],
             base64.b64encode(entry["body"]).decode("ascii"), entry["sha256"], json.dumps(entry["params_schema"], sort_keys=True),
             int(entry["risk_score"]), entry["risk_band"], json.dumps(entry["assessment"], sort_keys=True),
             entry["created_by"], entry["created_at"], entry["review_due"]),
        )
        return int(nxt)


def list_script_library(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT * FROM script_library ORDER BY id, version DESC").fetchall()
        return [_library_row(r, False) for r in rows]


def get_script_library_entry(paths: Dict[str, Path], entry_id: str, version: int) -> Optional[Dict[str, Any]]:
    with get_connection(paths) as conn:
        row = conn.execute("SELECT * FROM script_library WHERE id = ? AND version = ?", (entry_id, int(version))).fetchone()
        return _library_row(row, True) if row is not None else None


def revoke_script_library_entry(paths: Dict[str, Path], entry_id: str, version: int, by: str, reason: str) -> bool:
    with get_connection(paths) as conn:
        cur = conn.execute(
            "UPDATE script_library SET status = 'revoked', revoked_by = ?, revoked_at = ?, revoked_reason = ? "
            "WHERE id = ? AND version = ? AND status = 'active'",
            (by, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00"), reason, entry_id, int(version)),
        )
        return cur.rowcount > 0


def get_script_authoring_window(paths: Dict[str, Path]) -> Dict[str, Any]:
    with get_connection(paths) as conn:
        row = conn.execute("SELECT open_until, opened_by, opened_at FROM script_authoring_window WHERE id = 1").fetchone()
        return {"open_until": row["open_until"], "opened_by": row["opened_by"], "opened_at": row["opened_at"]} if row else \
            {"open_until": None, "opened_by": None, "opened_at": None}


def set_script_authoring_window(paths: Dict[str, Path], open_until: Optional[str], by: Optional[str]) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO script_authoring_window (id, open_until, opened_by, opened_at) VALUES (1,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET open_until=excluded.open_until, opened_by=excluded.opened_by, opened_at=excluded.opened_at",
            (open_until, by, now),
        )


def set_desired_state_policy_enabled(paths: Dict[str, Path], policy_id: str, enabled: bool) -> bool:
    with get_connection(paths) as conn:
        cur = conn.execute("UPDATE desired_state_policies SET enabled = ? WHERE id = ?", (1 if enabled else 0, policy_id))
        return cur.rowcount > 0


def delete_desired_state_policy(paths: Dict[str, Path], policy_id: str) -> bool:
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM desired_state_policies WHERE id = ?", (policy_id,))
        return cur.rowcount > 0


def get_capability_catalog_entry(paths: Dict[str, Path], capability: str) -> Optional[Dict[str, Any]]:
    """The authoritative source of a capability's default_risk_tier/escape_hatch, used to re-validate a
    stored policy's own risk_tier before serving it (see EndpointOpsServer.handle_agent_reconcile), since a
    row already in the database cannot be assumed to have passed the pre-signing check. Returns None for a
    capability this catalog does not know about, which the caller must treat as "cannot trust this
    policy's risk classification", not "assume low risk."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT capability, min_agent_version, default_risk_tier, escape_hatch "
            "FROM capability_catalog WHERE capability = ?",
            (capability,),
        ).fetchone()
        return dict(row) if row else None


def get_conform_entitlement(paths: Dict[str, Path], endpoint_identity: str) -> Optional[Dict[str, Any]]:
    """This endpoint's last-cached Licensing Authority entitlement, or None
    if it has never checked in / been refreshed. The caller
    (EndpointOpsServer.is_conform_entitled) is responsible for treating a
    row whose expires_at has passed as NOT entitled -- this function is a
    plain cache read, not a validity check."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT endpoint_identity, license_id, status, tier, capabilities_allowed_json, checked_at, expires_at "
            "FROM conform_entitlements WHERE endpoint_identity = ?",
            (endpoint_identity,),
        ).fetchone()
        return dict(row) if row else None


def upsert_conform_entitlement(
    paths: Dict[str, Path],
    endpoint_identity: str,
    license_id: str,
    status: str,
    tier: Optional[str],
    capabilities_allowed: List[str],
    checked_at: str,
    expires_at: str,
) -> None:
    """Replaces this endpoint's cached entitlement wholesale -- there is no
    partial-update case, since every field here comes from a single,
    already-signature-verified Licensing Authority response
    (EndpointOpsServer.verify_licensing_authority_response), never assembled
    piecemeal from multiple calls."""
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO conform_entitlements "
            "(endpoint_identity, license_id, status, tier, capabilities_allowed_json, checked_at, expires_at) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(endpoint_identity) DO UPDATE SET "
            "license_id=excluded.license_id, status=excluded.status, tier=excluded.tier, "
            "capabilities_allowed_json=excluded.capabilities_allowed_json, "
            "checked_at=excluded.checked_at, expires_at=excluded.expires_at",
            (endpoint_identity, license_id, status, tier, json.dumps(capabilities_allowed), checked_at, expires_at),
        )


def get_conform_execution_ticket(paths: Dict[str, Path], policy_hash: str, endpoint_identity: str) -> Optional[Dict[str, Any]]:
    """This (policy, endpoint)'s last-cached execution ticket, or None if
    none has ever been issued/refreshed for that exact pair. Like
    get_conform_entitlement, a plain cache read -- the caller
    (handle_agent_reconcile) is responsible for deciding whether an expired
    row is still worth attaching (it is: the broker will simply refuse an
    expired ticket itself, so there is no reason for Core to withhold it
    early -- see run_conform_ticket_refresh's own reasoning)."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT policy_hash, endpoint_identity, capability, ticket_payload_b64, ticket_signature_b64, issued_at, expires_at "
            "FROM conform_execution_tickets WHERE policy_hash = ? AND endpoint_identity = ?",
            (policy_hash, endpoint_identity),
        ).fetchone()
        return dict(row) if row else None


def discard_conform_execution_tickets_for_endpoint(paths: Dict[str, Path], endpoint_identity: str) -> int:
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM conform_execution_tickets WHERE endpoint_identity = ?", (endpoint_identity,))
        return cur.rowcount


def upsert_conform_execution_ticket(
    paths: Dict[str, Path],
    policy_hash: str,
    endpoint_identity: str,
    capability: str,
    ticket_payload_b64: str,
    ticket_signature_b64: str,
    issued_at: str,
    expires_at: str,
) -> None:
    """Replaces this (policy, endpoint) pair's cached ticket wholesale --
    every field here comes from a single Licensing Authority batch-ticket
    response entry, never assembled piecemeal. Stored verbatim: Core does
    not verify or re-derive these bytes (see this table's own DDL comment),
    it only relays what the Licensing Authority already signed."""
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO conform_execution_tickets "
            "(policy_hash, endpoint_identity, capability, ticket_payload_b64, ticket_signature_b64, issued_at, expires_at) "
            "VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(policy_hash, endpoint_identity) DO UPDATE SET "
            "capability=excluded.capability, ticket_payload_b64=excluded.ticket_payload_b64, "
            "ticket_signature_b64=excluded.ticket_signature_b64, issued_at=excluded.issued_at, expires_at=excluded.expires_at",
            (policy_hash, endpoint_identity, capability, ticket_payload_b64, ticket_signature_b64, issued_at, expires_at),
        )


def prune_conform_execution_tickets(paths: Dict[str, Path], older_than_days: int) -> int:
    """Housekeeping only: a ticket long past its own ExpiresAt is worthless to the broker (which enforces
    that itself) and to Core, so this just keeps the table from growing as policies are edited, removed or
    re-scoped. Called from run_retention_maintenance."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat(timespec="seconds")
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM conform_execution_tickets WHERE expires_at < ?", (cutoff,))
        return cur.rowcount


def list_capability_catalog(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Every known capability, for admin UI display (e.g. Core's gated
    Conform "Capabilities" page cross-referencing this against the current
    license's CapabilitiesAllowed) -- deliberately reads the live table
    rather than hardcoding the capability list in JS, so the UI can never
    drift from what capability_catalog (and therefore the broker/schema)
    actually knows about."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT capability, min_agent_version, default_risk_tier, escape_hatch "
            "FROM capability_catalog ORDER BY capability"
        ).fetchall()
        return [dict(r) for r in rows]


def get_or_create_planned_remediation_run(
    paths: Dict[str, Path],
    policy_id: str,
    policy_version: int,
    endpoint_identity: str,
    capability: str,
    retry_cooldown_minutes: int = 15,
    max_retry_cooldown_minutes: int = 240,
    max_consecutive_failures: int = 5,
) -> Optional[Dict[str, Any]]:
    """Idempotent across repeated /api/agent/reconcile polls for the same
    policy+endpoint: reuses an existing non-terminal ('planned'/'dispatched')
    run rather than minting a fresh remediation_runs row -- and therefore a
    fresh RemediationRunId -- on every poll, since that id is what the
    eventual /api/agent/report callback must reference back to.

    A prior 'verified' run does NOT block a new attempt, and resets any
    failure streak to zero: this is continuous reconciliation, not
    one-shot convergence, so a capability whose own logic is already
    idempotent (e.g. Package.Ensure no-ops if the package is already in the
    desired state) should keep being re-served on every poll to catch
    future drift, not just once, and a capability that is currently
    succeeding must not accumulate backoff from a failure long in its past.

    A prior 'failed' run backs off exponentially rather than on a single
    fixed window: retry_cooldown_minutes after the 1st consecutive
    failure, doubling each additional consecutive failure, capped at
    max_retry_cooldown_minutes -- so a capability erroring on every
    attempt is retried less and less often instead of hammering the same
    broken operation on every single check-in poll. After
    max_consecutive_failures in a row, the run is marked 'given_up' (a
    terminal state distinct from 'failed') and this returns None every
    time thereafter for this exact policy_id/policy_version/
    endpoint_identity -- there is deliberately no automatic recovery from
    'given_up'. The only way to retry is a new policy_version (the
    operator edits and re-signs the policy, e.g. after fixing whatever was
    actually wrong), which starts an entirely fresh remediation_runs
    history and failure streak, since this table is scoped by policy
    version, not just policy id.

    This is the smallest guard that keeps remediation wiring safe to run; it does not cover drift after a
    successful fix (see policy_drift). Callers must treat None as "policy not served this
    round", not an error.
    """
    with get_connection(paths) as conn:
        # `rowid DESC` breaks ties in `started_at DESC`: now_iso() has second precision, so rows for the same policy+endpoint
        # inserted within one second would otherwise have no reliable order.
        existing_active = conn.execute(
            "SELECT * FROM remediation_runs WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ? "
            "AND state IN ('planned', 'dispatched') ORDER BY started_at DESC, rowid DESC LIMIT 1",
            (policy_id, policy_version, endpoint_identity),
        ).fetchone()
        if existing_active is not None:
            return dict(existing_active)

        recent_rows = conn.execute(
            "SELECT * FROM remediation_runs WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ? "
            "ORDER BY started_at DESC, rowid DESC LIMIT ?",
            (policy_id, policy_version, endpoint_identity, max(max_consecutive_failures, 1)),
        ).fetchall()
        most_recent = recent_rows[0] if recent_rows else None

        if most_recent is not None and most_recent["state"] == "given_up":
            return None

        if most_recent is not None and most_recent["state"] == "failed":
            consecutive_failures = 0
            for row in recent_rows:
                if row["state"] == "failed":
                    consecutive_failures += 1
                else:
                    break

            if consecutive_failures >= max_consecutive_failures:
                conn.execute("UPDATE remediation_runs SET state = 'given_up' WHERE id = ?", (most_recent["id"],))
                return None

            if most_recent["completed_at"]:
                cooldown_minutes = min(retry_cooldown_minutes * (2 ** (consecutive_failures - 1)), max_retry_cooldown_minutes)
                try:
                    completed_dt = datetime.fromisoformat(str(most_recent["completed_at"]).replace("Z", "+00:00"))
                    if completed_dt.tzinfo is None:
                        completed_dt = completed_dt.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) - completed_dt < timedelta(minutes=cooldown_minutes):
                        return None
                except ValueError:
                    pass  # malformed completed_at -- fail open to retrying, not permanently stuck

        run_id = str(uuid.uuid4())
        started_at = now_iso()
        next_attempt_count = (int(most_recent["attempt_count"]) if most_recent is not None else -1) + 1
        conn.execute(
            "INSERT INTO remediation_runs (id, policy_id, policy_version, endpoint_identity, capability, state, started_at, attempt_count) "
            "VALUES (?, ?, ?, ?, ?, 'planned', ?, ?)",
            (run_id, policy_id, policy_version, endpoint_identity, capability, started_at, next_attempt_count),
        )
        return {
            "id": run_id,
            "policy_id": policy_id,
            "policy_version": policy_version,
            "endpoint_identity": endpoint_identity,
            "capability": capability,
            "state": "planned",
            "started_at": started_at,
            "attempt_count": next_attempt_count,
        }


def record_remediation_run_result(
    paths: Dict[str, Path],
    remediation_run_id: str,
    endpoint_identity: str,
    ok: bool,
    error: Optional[str],
    before_state: Any,
    after_state: Any,
    verification_result: Optional[str],
) -> bool:
    """Applies the capability broker's outcome (relayed to the server via
    /api/agent/report's ConformResults) to its remediation_runs row.

    Scoped by endpoint_identity as well as id: an endpoint's own credentials
    must not be usable to overwrite a DIFFERENT endpoint's remediation_runs
    row just by guessing or replaying a RemediationRunId. Also scoped to
    state IN ('planned', 'dispatched') -- a stale or already-terminal run
    being reported again (e.g. a retried report after a dropped connection)
    is a no-op, not an error, and must not flip an already-terminal row back
    to a different terminal state.

    Returns False if no matching, still-active row was found for this
    endpoint (nothing was updated) -- callers should treat that as "ignore,"
    not raise."""
    # An observe-only pass changed nothing, so it can neither prove convergence
    # ("verified") nor count as a failure: it is recorded as "observed", and the
    # broker's own after-state says whether anything would change.
    if ok and str(verification_result or "") == "observed-only":
        new_state = "observed"
    else:
        new_state = "verified" if ok else "failed"
    before_json = json.dumps(before_state) if before_state is not None else None
    after_json = json.dumps(after_state) if after_state is not None else None
    with get_connection(paths) as conn:
        cur = conn.execute(
            "UPDATE remediation_runs SET state = ?, before_state_json = ?, after_state_json = ?, "
            "verification_result = ?, last_error = ?, completed_at = ? "
            "WHERE id = ? AND endpoint_identity = ? AND state IN ('planned', 'dispatched')",
            (new_state, before_json, after_json, verification_result, error, now_iso(), remediation_run_id, endpoint_identity),
        )
        return cur.rowcount > 0


# Reverts (a fix that was undone) after which a policy stops being served to an endpoint. The first change is the fix itself, so this
# many reverts is this many plus one consecutive runs that each had to change something.
DRIFT_REVERT_LIMIT = 3


def _same_json(a: Optional[str], b: Optional[str]) -> bool:
    try:
        return json.loads(a) == json.loads(b) if a is not None and b is not None else a == b
    except (TypeError, ValueError):
        return a == b


def note_run_for_drift(paths: Dict[str, Path], remediation_run_id: str, endpoint_identity: str, limit: int = DRIFT_REVERT_LIMIT) -> Optional[Dict[str, Any]]:
    """Call after a run result is recorded. A verified run whose state the broker itself observed (never a script's own report) that had to
    change something extends the streak; one that found nothing to change ends it. When the streak shows `limit` reverts the circuit opens
    and the details are returned once, so the caller can say so; every other outcome returns None."""
    with get_connection(paths) as conn:
        run = conn.execute(
            "SELECT policy_id, policy_version, capability, state, verification_result, before_state_json, after_state_json "
            "FROM remediation_runs WHERE id = ? AND endpoint_identity = ?", (remediation_run_id, endpoint_identity)).fetchone()
        if run is None or run["state"] != "verified" or run["verification_result"] != "observed":
            return None
        key = (run["policy_id"], int(run["policy_version"]), endpoint_identity)
        row = conn.execute("SELECT * FROM policy_drift WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ?", key).fetchone()
        if _same_json(run["before_state_json"], run["after_state_json"]):
            if row is not None and not row["circuit_open"]:
                conn.execute("DELETE FROM policy_drift WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ?", key)
            return None
        now = now_iso()
        streak = (int(row["changed_streak"]) if row is not None else 0) + 1
        opens = streak - 1 >= limit and not (row is not None and row["circuit_open"])
        conn.execute(
            "INSERT INTO policy_drift (policy_id, policy_version, endpoint_identity, capability, changed_streak, first_changed_at, last_changed_at, circuit_open, opened_at) "
            "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(policy_id, policy_version, endpoint_identity) DO UPDATE SET "
            "changed_streak = excluded.changed_streak, last_changed_at = excluded.last_changed_at, "
            "circuit_open = MAX(policy_drift.circuit_open, excluded.circuit_open), opened_at = COALESCE(policy_drift.opened_at, excluded.opened_at)",
            (key[0], key[1], key[2], run["capability"], streak, now, now, 1 if opens else 0, now if opens else None))
        if not opens:
            return None
        first = conn.execute("SELECT first_changed_at FROM policy_drift WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ?", key).fetchone()
        return {"PolicyId": key[0], "PolicyVersion": key[1], "Endpoint": endpoint_identity, "Capability": run["capability"],
                "Reverts": streak - 1, "FirstChangedAt": first["first_changed_at"] if first else now, "OpenedAt": now}


def policy_drift_open(paths: Dict[str, Path], policy_id: str, policy_version: int, endpoint_identity: str) -> Optional[Dict[str, Any]]:
    """The open circuit for this policy version on this endpoint, or None."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT * FROM policy_drift WHERE policy_id = ? AND policy_version = ? AND endpoint_identity = ? AND circuit_open = 1",
            (str(policy_id), int(policy_version), str(endpoint_identity))).fetchone()
        return dict(row) if row is not None else None


CONFORM_CASE_PREFIX = "policy:"


def sync_conform_drift_cases(paths: Dict[str, Path], endpoint_identity: str, scan_run_id: str = "") -> Dict[str, int]:
    """Make the endpoint's open `conform` resolution cases match its open drift circuits
    A circuit that is open for the policy version
    currently stored is a gap EndpointOps could not close by itself, so it is a case: reason
    `did-not-hold`, with what is known (how many times it was set and put back, since when) and what is
    not (what is changing it). A circuit for a policy version that is no longer the current one, or for a
    policy that was deleted, has been answered by the administrator signing a new version, so its case
    closes. A dismissed case stays dismissed. This only records a gap; it changes no policy, no run, and
    no conformance count."""
    identity = _clean(endpoint_identity)
    if not identity:
        return {"opened": 0, "kept": 0, "closed": 0}
    current = {str(p["id"]): int(p["version"]) for p in list_all_desired_state_policies(paths)}
    cases = []
    for row in list_open_policy_drift(paths):
        if _clean(row.get("endpoint_identity")) != identity:
            continue
        policy_id, version = str(row["policy_id"]), int(row["policy_version"])
        if current.get(policy_id) != version:
            continue
        cases.append({
            "target": f"{CONFORM_CASE_PREFIX}{policy_id}:{version}",
            "reason_code": "did-not-hold",
            "needs": "what is changing this setting back (a Group Policy, a management tool, a script or a security product)",
            "detail": {"policy_id": policy_id, "policy_version": version, "package": _clean(row.get("capability")), "vendor": "",
                       "reverts": max(int(row.get("changed_streak") or 1) - 1, 1), "first_changed_at": row.get("first_changed_at"),
                       "opened_at": row.get("opened_at")},
        })
    return replace_resolution_cases(paths, "conform", identity, scan_run_id, cases, target_prefix=CONFORM_CASE_PREFIX)


def list_open_policy_drift(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM policy_drift WHERE circuit_open = 1 ORDER BY opened_at DESC").fetchall()]


def latest_remediation_runs_for_endpoint(paths: Dict[str, Path], endpoint_identity: str) -> Dict[str, Dict[str, Any]]:
    """The most recent remediation_runs row per policy for one endpoint,
    keyed by policy_id.

    "Most recent" is by completed_at, falling back to started_at for a run
    that is still in flight. The tiebreak is `rowid`, not `id`: timestamps are
    recorded to the second, so two runs for the same policy and endpoint
    completing inside one tick compare equal -- and `id` is a random hex
    string, so ordering on it returns whichever row sorts higher by accident,
    which is the older run about half the time. `rowid` increases with insert
    order, so the later-written run wins deterministically.

    A policy whose newest run is older than the policy's current
    version is still returned -- deciding whether a stale run counts is the
    caller's judgement, and silently dropping it here would hide the fact
    that a new version has not been reconciled yet.
    """
    identity = str(endpoint_identity or "").strip()
    if not identity:
        return {}
    with get_connection(paths) as conn:
        rows = conn.execute(
            """
            SELECT r.* FROM remediation_runs r
            WHERE r.endpoint_identity = ?
              AND r.id = (
                SELECT r2.id FROM remediation_runs r2
                WHERE r2.endpoint_identity = r.endpoint_identity
                  AND r2.policy_id = r.policy_id
                ORDER BY COALESCE(r2.completed_at, r2.started_at) DESC, r2.rowid DESC
                LIMIT 1
              )
            ORDER BY r.policy_id
            """,
            (identity,),
        ).fetchall()
        return {str(dict(r)["policy_id"]): dict(r) for r in rows}


def list_given_up_remediation_runs(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Every policy+endpoint combination that has exhausted its retry
    budget (see get_or_create_planned_remediation_run) and will not be
    retried again without a new policy_version."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT * FROM remediation_runs WHERE state = 'given_up' ORDER BY completed_at DESC, started_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def _upsert_known_package_row(conn: sqlite3.Connection, package_id: str, package_name: str, platform: str, seen_at: str) -> None:
    # A single INSERT ... ON CONFLICT DO UPDATE is atomic, so concurrent check-ins for the same package_id cannot collide
    # within record_known_packages' shared transaction.
    conn.execute(
        """
        INSERT INTO known_packages (package_id, package_name, platforms, first_seen_at, last_seen_at, seen_count)
        VALUES (?, ?, ?, ?, ?, 1)
        ON CONFLICT(package_id) DO UPDATE SET
            package_name = CASE WHEN excluded.package_name != '' THEN excluded.package_name ELSE known_packages.package_name END,
            platforms = CASE
                WHEN excluded.platforms = '' THEN known_packages.platforms
                WHEN ',' || known_packages.platforms || ',' LIKE '%,' || excluded.platforms || ',%' THEN known_packages.platforms
                WHEN known_packages.platforms = '' THEN excluded.platforms
                ELSE known_packages.platforms || ',' || excluded.platforms
            END,
            last_seen_at = excluded.last_seen_at,
            seen_count = known_packages.seen_count + 1
        """,
        (package_id, str(package_name or ""), str(platform or ""), seen_at, seen_at),
    )


def upsert_known_package(paths: Dict[str, Path], package_id: str, package_name: str, platform: str, seen_at: Optional[str] = None) -> None:
    package_id = str(package_id or "").strip()
    if not package_id:
        return
    with get_connection(paths) as conn:
        _upsert_known_package_row(conn, package_id, package_name, str(platform or "").strip(), seen_at or now_iso())


def record_known_packages(paths: Dict[str, Path], items: List[Dict[str, Any]], platform: str) -> int:
    """Batch variant of upsert_known_package() for a single check-in/report's
    software inventory (up to MaxItems, default 2000) -- shares one
    connection across every row instead of opening/closing one per package,
    which upsert_known_package()'s per-call-one-connection design would
    otherwise do thousands of times per check-in at fleet scale."""
    if not items:
        return 0
    seen_at = now_iso()
    platform = str(platform or "").strip()
    count = 0
    with get_connection(paths) as conn:
        for item in items:
            if not isinstance(item, dict):
                continue
            package_id = str(item.get("Name") or "").strip()
            if not package_id:
                continue
            _upsert_known_package_row(conn, package_id, package_id, platform, seen_at)
            count += 1
    return count


def search_known_packages(paths: Dict[str, Path], query: str = "", limit: int = 25) -> List[Dict[str, Any]]:
    like = f"%{query.strip()}%" if query and query.strip() else "%"
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT package_id, package_name, platforms, seen_count, first_seen_at, last_seen_at "
            "FROM known_packages WHERE package_id LIKE ? OR package_name LIKE ? "
            "ORDER BY seen_count DESC, last_seen_at DESC LIMIT ?",
            (like, like, max(1, min(200, int(limit)))),
        ).fetchall()
        return [dict(r) for r in rows]


# Upper bound on how many rows one source may contribute (roughly 6x the current winget repository size), so a malformed or
# hostile index cannot grow the encrypted database without limit. Ingestion refuses the whole batch rather than truncating it.
PACKAGE_CATALOG_MAX_ROWS_PER_SOURCE = 60000

# Sources this table will accept; anything else would produce rows no UI filters on and nothing cleans up.
PACKAGE_CATALOG_SOURCES = ("winget", "msstore", "apt", "dnf", "brew")


# Cap on catalogue size: small enough that a wrong or hostile feed cannot fill the data volume.
KEV_CATALOG_MAX_ROWS = 100000


def replace_kev_catalog(paths: Dict[str, Path], rows: List[Dict[str, Any]]) -> int:
    """Current-state wholesale replace of the KEV catalogue, the same shape and
    the same two refusals as replace_package_catalog_for_source() above.

    Wholesale rather than upsert because CISA does remove entries, and a CVE
    that is no longer listed must stop being badged as known-exploited --
    an upsert-only path would keep flagging it forever.

    An empty `rows` is a no-op that KEEPS the existing catalogue. A failed
    fetch and a genuinely empty feed are indistinguishable here, and of the two
    possible wrong answers, "still shows last week's KEV flags" is far better
    than "silently stops flagging anything" -- the second removes a warning
    without telling anyone it is gone.

    Returns the number of rows written.
    """
    if not rows:
        return 0
    if len(rows) > KEV_CATALOG_MAX_ROWS:
        raise ValueError(
            f"KEV catalogue refresh returned {len(rows)} rows, over the "
            f"{KEV_CATALOG_MAX_ROWS} cap; keeping the previous catalogue"
        )
    fetched_at = now_iso()
    prepared = []
    for row in rows:
        cve_id = str(row.get("cve_id") or "").strip().upper()
        if not cve_id:
            continue
        prepared.append((
            cve_id,
            str(row.get("vendor_project") or "").strip() or None,
            str(row.get("product") or "").strip() or None,
            str(row.get("vulnerability_name") or "").strip() or None,
            str(row.get("date_added") or "").strip() or None,
            str(row.get("due_date") or "").strip() or None,
            1 if row.get("known_ransomware") else 0,
            fetched_at,
        ))
    if not prepared:
        return 0
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM kev_catalog")
        conn.executemany(
            """
            INSERT INTO kev_catalog
                (cve_id, vendor_project, product, vulnerability_name, date_added, due_date, known_ransomware, fetched_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                vendor_project=excluded.vendor_project,
                product=excluded.product,
                vulnerability_name=excluded.vulnerability_name,
                date_added=excluded.date_added,
                due_date=excluded.due_date,
                known_ransomware=excluded.known_ransomware,
                fetched_at=excluded.fetched_at
            """,
            prepared,
        )
    return len(prepared)


def kev_catalog_status(paths: Dict[str, Path]) -> Dict[str, Any]:
    """How many entries are held and when they were fetched -- so the Core can
    distinguish "no CVE here is known-exploited" from "the KEV catalogue has
    never been ingested", which look identical in the findings table."""
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS entries, MAX(fetched_at) AS fetched_at, "
            "SUM(CASE WHEN known_ransomware = 1 THEN 1 ELSE 0 END) AS ransomware FROM kev_catalog"
        ).fetchone()
    data = dict(row) if row else {}
    state = read_run_state(paths, "kev-refresh")
    return {
        "Entries": int(data.get("entries") or 0),
        "FetchedAt": data.get("fetched_at"),
        "RansomwareEntries": int(data.get("ransomware") or 0),
        # What the last refresh attempt did, so a catalogue that has quietly stopped updating shows its cause. Empty until
        # the refresh job has run once with this version.
        "LastAttemptAt": state.get("EndedAt") or state.get("StartedAt") or "",
        "LastResult": state.get("State") or "",
        "LastError": state.get("Error") or "",
    }


RUN_STATE_NAMES = ("scan", "kb-sync", "kev-refresh")


def run_state_path(paths: Dict[str, Path], name: str) -> Path:
    if name not in RUN_STATE_NAMES:
        raise ValueError(f"Unknown run state: {name}")
    return Path(paths["data_dir"]) / f"vuln-run-{name}.json"


def read_run_state(paths: Dict[str, Path], name: str) -> Dict[str, Any]:
    """The last queued, started or finished run of one vulnerability job (scan, knowledge-base sync, KEV refresh): State is
    queued, running, ok or failed, with the times and, for a failure, the cause. {} when it has never been recorded."""
    try:
        doc = json.loads(run_state_path(paths, name).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except Exception:
        return {}


def write_run_state(paths: Dict[str, Path], name: str, state: Dict[str, Any], merge: bool = True) -> None:
    """Best effort: a job must never fail because its progress could not be recorded."""
    try:
        target = run_state_path(paths, name)
        doc = dict(read_run_state(paths, name)) if merge else {}
        doc.update(state)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f"{target.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
        tmp.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
        try:
            os.chmod(tmp, 0o640)
        except OSError:
            pass
        os.replace(tmp, target)
    except Exception:
        pass


def replace_package_catalog_for_source(paths: Dict[str, Path], source: str, rows: List[Dict[str, Any]]) -> int:
    """Current-state wholesale replace of one source's catalogue, the same
    shape as replace_vulnerability_findings_for_endpoint() below: a package
    withdrawn upstream has to actually disappear, which an upsert-only path
    would never do.

    Two deliberate refusals, both fail-safe rather than fail-quiet:

    * An empty `rows` is a no-op that KEEPS the existing catalogue. A failed
      fetch, a truncated download or an index whose schema moved all arrive
      here as "zero rows", and wiping a working catalogue because an upstream
      refresh went wrong would break policy authoring at exactly the moment
      nobody is watching a timer job. Callers that genuinely mean "empty this
      source" call clear_package_catalog_source().
    * More than PACKAGE_CATALOG_MAX_ROWS_PER_SOURCE rows raises, leaving the
      previous catalogue in place.

    Returns the number of rows written.
    """
    source = str(source or "").strip().lower()
    if source not in PACKAGE_CATALOG_SOURCES:
        raise ValueError(f"unsupported package catalogue source: {source!r}")
    if not rows:
        return 0
    if len(rows) > PACKAGE_CATALOG_MAX_ROWS_PER_SOURCE:
        raise ValueError(
            f"package catalogue refresh for {source} returned {len(rows)} rows, "
            f"over the {PACKAGE_CATALOG_MAX_ROWS_PER_SOURCE} cap; keeping the previous catalogue"
        )
    refreshed_at = now_iso()
    prepared = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        package_id = str(row.get("package_id") or "").strip()
        if not package_id:
            continue
        prepared.append(
            (
                source,
                package_id,
                str(row.get("package_name") or "").strip(),
                str(row.get("publisher") or "").strip(),
                str(row.get("latest_version") or "").strip(),
                str(row.get("moniker") or "").strip(),
                refreshed_at,
            )
        )
    if not prepared:
        # A batch that was entirely unusable must not be allowed to empty a working catalogue.
        return 0
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM package_catalog WHERE source = ?", (source,))
        # INSERT OR REPLACE rather than plain INSERT: an upstream index can carry the same identifier twice,
        # and one duplicate must not abort the whole refresh transaction.
        conn.executemany(
            "INSERT OR REPLACE INTO package_catalog "
            "(source, package_id, package_name, publisher, latest_version, moniker, refreshed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            prepared,
        )
    return len(prepared)


def clear_package_catalog_source(paths: Dict[str, Path], source: str) -> None:
    """The explicit "yes, really empty this source" path that
    replace_package_catalog_for_source() deliberately refuses to be."""
    source = str(source or "").strip().lower()
    if source not in PACKAGE_CATALOG_SOURCES:
        raise ValueError(f"unsupported package catalogue source: {source!r}")
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM package_catalog WHERE source = ?", (source,))


def search_package_catalog(
    paths: Dict[str, Path],
    query: str = "",
    sources: Optional[List[str]] = None,
    limit: int = 25,
) -> List[Dict[str, Any]]:
    """Substring search over the upstream catalogue.

    LIKE over a plaintext-side index stays usable here for the reason this
    module's docstring gives: SQLCipher encrypts below the SQL engine, not
    within it.

    Ordering is relevance-shaped rather than alphabetical, because an admin
    typing "chrome" wants Google.Chrome before Chromium-adjacent names: an
    exact identifier match first, then a display-name or moniker prefix, then
    anything else, and only then alphabetically for stability.
    """
    raw = str(query or "").strip()
    # LIKE metacharacters in operator input are escaped rather than honoured:
    # a stray "%" in a product name would otherwise silently widen the search.
    escaped = raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    like = f"%{escaped}%" if escaped else "%"
    prefix = f"{escaped}%" if escaped else "%"
    requested = [str(s or "").strip().lower() for s in (sources or [])]
    allowed = [s for s in requested if s in PACKAGE_CATALOG_SOURCES] or list(PACKAGE_CATALOG_SOURCES)
    placeholders = ",".join("?" for _ in allowed)
    sql = (
        "SELECT source, package_id, package_name, publisher, latest_version, moniker, refreshed_at "
        "FROM package_catalog "
        f"WHERE source IN ({placeholders}) AND ("
        "  package_id LIKE ? ESCAPE '\\' OR package_name LIKE ? ESCAPE '\\' OR moniker LIKE ? ESCAPE '\\') "
        "ORDER BY CASE "
        "  WHEN lower(package_id) = lower(?) THEN 0 "
        "  WHEN lower(package_name) LIKE lower(?) ESCAPE '\\' THEN 1 "
        "  WHEN lower(moniker) LIKE lower(?) ESCAPE '\\' THEN 2 "
        "  ELSE 3 END, "
        "package_name, package_id LIMIT ?"
    )
    params = list(allowed) + [like, like, like, raw, prefix, prefix, max(1, min(200, int(limit)))]
    with get_connection(paths) as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def get_package_catalog_entry(paths: Dict[str, Path], source: str, package_id: str) -> Optional[Dict[str, Any]]:
    """Exact, case-insensitive identifier lookup (pre-signature validation), not a search. Case-insensitive because
    winget itself resolves identifiers case-insensitively, so rejecting
    "7zip.7Zip" as unknown would be a false negative."""
    source = str(source or "").strip().lower()
    package_id = str(package_id or "").strip()
    if source not in PACKAGE_CATALOG_SOURCES or not package_id:
        return None
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT source, package_id, package_name, publisher, latest_version, moniker, refreshed_at "
            "FROM package_catalog WHERE source = ? AND lower(package_id) = lower(?)",
            (source, package_id),
        ).fetchone()
        return dict(row) if row else None


def package_catalog_status(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Per-source row count and newest refresh timestamp. The UI needs this to
    tell "no results because nothing matched" apart from "no results because
    this source was never ingested" -- two states an empty result list cannot
    distinguish, and conflating them makes a never-run timer look like a
    working search with a bad query."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT source, COUNT(*) AS row_count, MAX(refreshed_at) AS refreshed_at "
            "FROM package_catalog GROUP BY source ORDER BY source"
        ).fetchall()
        return [dict(r) for r in rows]


def replace_vulnerability_findings_for_endpoint(paths: Dict[str, Path], endpoint_identity: str, scan_run_id: str, findings: List[Dict[str, Any]]) -> None:
    """Current-state upsert: every row for this endpoint not reconfirmed by
    this call is deleted, so a package that got updated/patched since the
    last scan actually stops showing a finding. findings is a list of
    {package_name, package_version, ecosystem, vuln_id}."""
    endpoint_identity = str(endpoint_identity or "").strip()
    if not endpoint_identity:
        return
    seen_at = now_iso()
    with get_connection(paths) as conn:
        keep_keys = set()
        for f in findings:
            package_name = str(f.get("package_name") or "").strip()
            vuln_id = str(f.get("vuln_id") or "").strip()
            if not package_name or not vuln_id:
                continue
            keep_keys.add((package_name, vuln_id))
            conn.execute(
                """
                INSERT INTO vulnerability_findings (endpoint_identity, package_name, package_version, ecosystem, vuln_id, scan_run_id, first_seen_at, last_seen_at, candidate_version, fixed_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_identity, package_name, vuln_id) DO UPDATE SET
                    package_version = excluded.package_version,
                    ecosystem = excluded.ecosystem,
                    scan_run_id = excluded.scan_run_id,
                    last_seen_at = excluded.last_seen_at,
                    candidate_version = excluded.candidate_version,
                    fixed_version = excluded.fixed_version
                """,
                (endpoint_identity, package_name, str(f.get("package_version") or "").strip(), str(f.get("ecosystem") or "").strip(), vuln_id, scan_run_id, seen_at, seen_at, str(f.get("candidate_version") or "").strip() or None, str(f.get("fixed_version") or "").strip() or None),
            )
        existing = conn.execute(
            "SELECT package_name, vuln_id FROM vulnerability_findings WHERE endpoint_identity = ?",
            (endpoint_identity,),
        ).fetchall()
        stale = [(endpoint_identity, row["package_name"], row["vuln_id"]) for row in existing if (row["package_name"], row["vuln_id"]) not in keep_keys]
        if stale:
            conn.executemany(
                "DELETE FROM vulnerability_findings WHERE endpoint_identity = ? AND package_name = ? AND vuln_id = ?",
                stale,
            )


def replace_vulnerability_findings_for_endpoint_ecosystem_prefix(paths: Dict[str, Path], endpoint_identity: str, scan_run_id: str, findings: List[Dict[str, Any]], ecosystem_prefix: str) -> None:
    """Same upsert-then-delete-stale shape as
    replace_vulnerability_findings_for_endpoint above, but the "existing"
    read and the stale delete are both scoped to ecosystem LIKE
    '<prefix>%' -- for the incremental per-endpoint rescan worker, which
    recomputes only one source's findings (e.g. 'MSRC:<product>' rows) and
    must not delete that endpoint's still-valid findings from other sources
    (e.g. 'NVD:<vendor>:<product>' rows)."""
    endpoint_identity = str(endpoint_identity or "").strip()
    ecosystem_prefix = str(ecosystem_prefix or "").strip()
    if not endpoint_identity or not ecosystem_prefix:
        return
    like_pattern = ecosystem_prefix.replace("%", "") + "%"
    seen_at = now_iso()
    with get_connection(paths) as conn:
        keep_keys = set()
        for f in findings:
            package_name = str(f.get("package_name") or "").strip()
            vuln_id = str(f.get("vuln_id") or "").strip()
            if not package_name or not vuln_id:
                continue
            keep_keys.add((package_name, vuln_id))
            conn.execute(
                """
                INSERT INTO vulnerability_findings (endpoint_identity, package_name, package_version, ecosystem, vuln_id, scan_run_id, first_seen_at, last_seen_at, candidate_version, fixed_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_identity, package_name, vuln_id) DO UPDATE SET
                    package_version = excluded.package_version,
                    ecosystem = excluded.ecosystem,
                    scan_run_id = excluded.scan_run_id,
                    last_seen_at = excluded.last_seen_at,
                    candidate_version = excluded.candidate_version,
                    fixed_version = excluded.fixed_version
                """,
                (endpoint_identity, package_name, str(f.get("package_version") or "").strip(), str(f.get("ecosystem") or "").strip(), vuln_id, scan_run_id, seen_at, seen_at, str(f.get("candidate_version") or "").strip() or None, str(f.get("fixed_version") or "").strip() or None),
            )
        existing = conn.execute(
            "SELECT package_name, vuln_id FROM vulnerability_findings WHERE endpoint_identity = ? AND ecosystem LIKE ?",
            (endpoint_identity, like_pattern),
        ).fetchall()
        stale = [(endpoint_identity, row["package_name"], row["vuln_id"]) for row in existing if (row["package_name"], row["vuln_id"]) not in keep_keys]
        if stale:
            conn.executemany(
                "DELETE FROM vulnerability_findings WHERE endpoint_identity = ? AND package_name = ? AND vuln_id = ?",
                stale,
            )


def get_endpoint_scan_state(paths: Dict[str, Path], endpoint_identity: str) -> Optional[Dict[str, Any]]:
    endpoint_identity = str(endpoint_identity or "").strip()
    if not endpoint_identity:
        return None
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT endpoint_identity, last_scanned_build, last_scanned_ubr, last_scanned_at, last_scan_run_id "
            "FROM endpoint_scan_state WHERE endpoint_identity = ?",
            (endpoint_identity,),
        ).fetchone()
        return dict(row) if row else None


def get_endpoint_scan_states_bulk(paths: Dict[str, Path], endpoint_identities: List[str]) -> Dict[str, Dict[str, Any]]:
    """Batched form of get_endpoint_scan_state for the daily full scan loop,
    which needs every scanned endpoint's prior state and should not do one
    query per endpoint (mirrors the endpoint_identities IN (...) filter
    already used by query_vulnerability_findings)."""
    identities = [str(i or "").strip() for i in endpoint_identities if str(i or "").strip()]
    if not identities:
        return {}
    with get_connection(paths) as conn:
        placeholders = ",".join("?" for _ in identities)
        rows = conn.execute(
            f"SELECT endpoint_identity, last_scanned_build, last_scanned_ubr, last_scanned_at, last_scan_run_id "
            f"FROM endpoint_scan_state WHERE endpoint_identity IN ({placeholders})",
            identities,
        ).fetchall()
        return {row["endpoint_identity"]: dict(row) for row in rows}


def record_endpoint_scan_state(paths: Dict[str, Path], endpoint_identity: str, build_number: str, ubr: str, scan_run_id: str) -> None:
    endpoint_identity = str(endpoint_identity or "").strip()
    if not endpoint_identity:
        return
    with get_connection(paths) as conn:
        conn.execute(
            """
            INSERT INTO endpoint_scan_state (endpoint_identity, last_scanned_build, last_scanned_ubr, last_scanned_at, last_scan_run_id)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(endpoint_identity) DO UPDATE SET
                last_scanned_build = excluded.last_scanned_build,
                last_scanned_ubr = excluded.last_scanned_ubr,
                last_scanned_at = excluded.last_scanned_at,
                last_scan_run_id = excluded.last_scan_run_id
            """,
            (endpoint_identity, str(build_number or "").strip(), str(ubr or "").strip(), now_iso(), scan_run_id),
        )


def query_vulnerability_findings(paths: Dict[str, Path], endpoint_identity: Optional[str] = None, vuln_id: Optional[str] = None, limit: int = 2000, min_severity: Optional[str] = None, min_score: Optional[float] = None, max_score: Optional[float] = None, endpoint_identities: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    clauses = []
    params: List[Any] = []
    if endpoint_identity:
        clauses.append("f.endpoint_identity = ?")
        params.append(endpoint_identity)
    if vuln_id:
        # Fetches the per-endpoint detail for one CVE/vuln_id, in the same flat-row shape as the endpoint_identity-filtered case.
        clauses.append("f.vuln_id = ?")
        params.append(vuln_id)
    # min_severity/min_score/max_score/endpoint_identities back the Graphs tab's per-widget filters. endpoint_identities (an allowlist
    # resolved server-side from an OS/tag filter) is separate from endpoint_identity (exact-match drill-down above).
    if min_severity:
        clauses.append(f"{_SEVERITY_RANK_SQL} >= (CASE ? WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)")
        params.append(min_severity)
    if min_score is not None:
        clauses.append("d.severity_score >= ?")
        params.append(float(min_score))
    if max_score is not None:
        clauses.append("d.severity_score <= ?")
        params.append(float(max_score))
    if endpoint_identities:
        clauses.append(f"f.endpoint_identity IN ({','.join('?' for _ in endpoint_identities)})")
        params.extend(endpoint_identities)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(10000, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"""
            SELECT f.endpoint_identity, f.package_name, f.package_version, f.ecosystem, f.vuln_id,
                   f.first_seen_at, f.last_seen_at, f.candidate_version, f.fixed_version,
                   d.cve_id, d.severity, d.severity_label, d.severity_score, d.summary, d.references_json,
                   d.fixed_versions_json
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_details d ON d.vuln_id = f.vuln_id
            {where}
            ORDER BY f.last_seen_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [_with_finding_fix(dict(r)) for r in rows]


def _with_finding_fix(row: Dict[str, Any]) -> Dict[str, Any]:
    """The fix shown for a finding. An NVD finding's fixed version is the one decided for this endpoint's installed
    version, stored on the finding; the per-advisory value in vulnerability_details covers every release branch of the
    product at once (a .NET 8 fix is not a fix for a .NET 10 install), so it is never used for an NVD finding."""
    ecosystem = str(row.get("ecosystem") or "")
    if ecosystem.startswith("NVD:"):
        own = str(row.get("fixed_version") or "").strip()
        row["fixed_versions_json"] = json.dumps({ecosystem: own}) if own else "{}"
    return row


# Severity ranking shared by the ORDER BY/WHERE clauses below: ranks by severity_label via CASE, never severity_score, because
# sources that report only a plain-word severity (e.g. Debian) have no CVSS vector, so severity_score is often NULL
# while severity_label is normalized across OSV/MSRC/NVD (see cvss_severity_label_and_score() in EndpointOpsServer.py).
_SEVERITY_RANK_SQL = "CASE d.severity_label WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END"


def query_vulnerabilities_by_cve(paths: Dict[str, Path], min_severity: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    """Aggregates vulnerability_findings by vuln_id: one row per CVE/advisory
    with an affected_endpoint_count, for the Dashboard's CVE-centric view.
    Companion to query_vulnerability_findings(), which remains the flat
    per-endpoint source -- call that with vuln_id= to get the per-endpoint
    detail for a row this function returns (see its docstring for why this
    is a two-step fetch rather than GROUP_CONCAT-ing endpoint/package
    columns together: SQLite gives no guaranteed row-correlation across
    independent GROUP_CONCAT calls in the same aggregated row, so the
    per-endpoint fields can't be safely zipped back into pairs)."""
    clauses = []
    params: List[Any] = []
    if min_severity:
        clauses.append(f"{_SEVERITY_RANK_SQL} >= (CASE ? WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)")
        params.append(min_severity)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(2000, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"""
            SELECT f.vuln_id, d.cve_id, d.severity_label, d.severity_score, d.summary,
                   d.references_json, d.fixed_versions_json,
                   CASE WHEN k.cve_id IS NULL THEN 0 ELSE 1 END AS kev_listed,
                   k.due_date AS kev_due_date,
                   COALESCE(k.known_ransomware, 0) AS kev_ransomware,
                   COUNT(DISTINCT f.endpoint_identity) AS affected_endpoint_count,
                   MAX(f.last_seen_at) AS last_seen_at, MIN(f.first_seen_at) AS first_seen_at
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_details d ON d.vuln_id = f.vuln_id
            -- Matched on the CVE id where OSV gave us one, falling back to the
            -- vuln_id itself, which IS the CVE id for most sources. The join
            -- is 1:1 on cve_id, so the bare k.* columns under GROUP BY are
            -- deterministic rather than an arbitrary row.
            LEFT JOIN kev_catalog k ON k.cve_id = UPPER(COALESCE(d.cve_id, f.vuln_id))
            {where}
            GROUP BY f.vuln_id
            -- Known-exploited outranks severity. A High that is being
            -- exploited in the wild is tonight's work; a Critical with no
            -- known exploit is this quarter's. Sorting by severity alone
            -- buries the first under the second, which is the whole reason
            -- for carrying this flag rather than only showing a badge.
            ORDER BY kev_listed DESC, {_SEVERITY_RANK_SQL} DESC, affected_endpoint_count DESC, f.vuln_id ASC
            LIMIT ?
            """,
            params,
        ).fetchall()
        own = conn.execute(
            "SELECT vuln_id, ecosystem, fixed_version FROM vulnerability_findings WHERE ecosystem LIKE 'NVD:%' GROUP BY vuln_id, ecosystem, fixed_version"
        ).fetchall()
    own_fixes: Dict[str, List[Tuple[str, str]]] = {}
    for r in own:
        own_fixes.setdefault(r["vuln_id"], []).append((r["ecosystem"], str(r["fixed_version"] or "").strip()))
    out = []
    for r in rows:
        row = dict(r)
        if row["vuln_id"] in own_fixes:
            try:
                merged = json.loads(row.get("fixed_versions_json") or "{}")
            except ValueError:
                merged = {}
            merged = {k: v for k, v in merged.items() if not str(k).startswith("NVD:")} if isinstance(merged, dict) else {}
            for n, (ecosystem, fixed) in enumerate(sorted(own_fixes[row["vuln_id"]])):
                if fixed:
                    merged[f"{ecosystem}#{n}"] = fixed
            row["fixed_versions_json"] = json.dumps(merged)
        out.append(row)
    return out


_VULN_COUNTS_BY_GROUP_COLUMNS = {"endpoint": "f.endpoint_identity", "package": "f.package_name"}
_SEVERITY_RANK_TO_LABEL = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Unknown"}


def record_vulnerability_history_snapshot(paths: Dict[str, Path], scan_run_id: str, captured_at: Optional[str] = None) -> None:
    """Appends one fleet-wide aggregate row to vulnerability_history for this
    scan run, for the Dashboard's Graphs-tab trend charts. Deliberately
    re-aggregates vulnerability_findings/vulnerability_details fresh here
    rather than accepting caller-supplied counts: run_vulnerability_scan()
    accumulates counts across three independently-gated sub-phases (any of
    which can partially fail or be disabled), so a fresh SELECT after all
    phases have written their findings is the only way to guarantee this
    snapshot matches what the Dashboard will actually query afterward.
    INSERT OR IGNORE keyed by scan_run_id makes this idempotent -- calling it
    twice for the same run is a no-op the second time. Also populates the
    granular vulnerability_history_findings sibling table (one row per
    endpoint+CVE for this run), guarded by its own existence check since it
    has no natural unique key to hang an ON CONFLICT off of."""
    captured_at = captured_at or now_iso()
    with get_connection(paths) as conn:
        row = conn.execute(
            f"""
            SELECT COUNT(*) AS total_findings,
                   SUM(CASE d.severity_label WHEN 'Critical' THEN 1 ELSE 0 END) AS critical_count,
                   SUM(CASE d.severity_label WHEN 'High' THEN 1 ELSE 0 END) AS high_count,
                   SUM(CASE d.severity_label WHEN 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                   SUM(CASE d.severity_label WHEN 'Low' THEN 1 ELSE 0 END) AS low_count,
                   SUM(CASE WHEN d.severity_label IS NULL OR d.severity_label NOT IN ('Critical','High','Medium','Low') THEN 1 ELSE 0 END) AS unknown_count,
                   COUNT(DISTINCT f.endpoint_identity) AS affected_endpoint_count,
                   COUNT(DISTINCT f.vuln_id) AS distinct_cve_count
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_details d ON d.vuln_id = f.vuln_id
            """
        ).fetchone()
        conn.execute(
            """
            INSERT OR IGNORE INTO vulnerability_history
                (scan_run_id, captured_at, total_findings, critical_count, high_count,
                 medium_count, low_count, unknown_count, affected_endpoint_count, distinct_cve_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_run_id, captured_at,
                row["total_findings"] or 0, row["critical_count"] or 0, row["high_count"] or 0,
                row["medium_count"] or 0, row["low_count"] or 0, row["unknown_count"] or 0,
                row["affected_endpoint_count"] or 0, row["distinct_cve_count"] or 0,
            ),
        )
        # The "already snapshotted this scan_run_id?" test is part of the INSERT, so two concurrent snapshots cannot both insert.
        # A single statement is atomic and writes serialize, so the second caller's NOT EXISTS sees the first one's committed rows.
        # There is no unique index because this table has many rows per scan_run_id.
        conn.execute(
            """
            INSERT INTO vulnerability_history_findings
                (scan_run_id, captured_at, endpoint_identity, vuln_id, severity_label, severity_score)
            SELECT ?, ?, f.endpoint_identity, f.vuln_id, d.severity_label, d.severity_score
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_details d ON d.vuln_id = f.vuln_id
            WHERE NOT EXISTS (
                SELECT 1 FROM vulnerability_history_findings WHERE scan_run_id = ?
            )
            """,
            (scan_run_id, captured_at, scan_run_id),
        )
        conn.commit()


def query_vulnerability_history(paths: Dict[str, Path], days: int = 30, limit: int = 90) -> List[Dict[str, Any]]:
    """Returns vulnerability_history rows oldest-first (unlike this module's
    usual most-recent-first convention) -- chronological order is what a
    Dashboard trend chart needs to plot directly without re-sorting."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).astimezone().isoformat(timespec="seconds")
    with get_connection(paths) as conn:
        rows = conn.execute(
            """
            SELECT scan_run_id, captured_at, total_findings, critical_count, high_count,
                   medium_count, low_count, unknown_count, affected_endpoint_count, distinct_cve_count
            FROM vulnerability_history
            WHERE captured_at >= ?
            ORDER BY captured_at ASC
            LIMIT ?
            """,
            (cutoff, max(1, min(3650, int(limit)))),
        ).fetchall()
        return [dict(r) for r in rows]


def query_vulnerability_history_filtered(
    paths: Dict[str, Path], days: int = 30, limit: int = 90,
    min_severity: Optional[str] = None, min_score: Optional[float] = None,
    max_score: Optional[float] = None, endpoint_identities: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Filtered sibling of query_vulnerability_history(), computed on demand
    from the granular vulnerability_history_findings table instead of the
    pre-aggregated one -- only call this when at least one filter is
    actually set; query_vulnerability_history() stays the cheap default
    path for the common unfiltered case. Returns the exact same 8-count row
    shape, oldest-first, so callers don't need to know which of the two
    functions produced a given result."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)))).astimezone().isoformat(timespec="seconds")
    clauses = ["captured_at >= ?"]
    params: List[Any] = [cutoff]
    if min_severity:
        rank_sql = "CASE severity_label WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END"
        clauses.append(f"{rank_sql} >= (CASE ? WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)")
        params.append(min_severity)
    if min_score is not None:
        clauses.append("severity_score >= ?")
        params.append(float(min_score))
    if max_score is not None:
        clauses.append("severity_score <= ?")
        params.append(float(max_score))
    if endpoint_identities:
        placeholders = ",".join("?" for _ in endpoint_identities)
        clauses.append(f"endpoint_identity IN ({placeholders})")
        params.extend(endpoint_identities)
    where = "WHERE " + " AND ".join(clauses)
    params.append(max(1, min(3650, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"""
            SELECT scan_run_id, MIN(captured_at) AS captured_at,
                   COUNT(*) AS total_findings,
                   SUM(CASE severity_label WHEN 'Critical' THEN 1 ELSE 0 END) AS critical_count,
                   SUM(CASE severity_label WHEN 'High' THEN 1 ELSE 0 END) AS high_count,
                   SUM(CASE severity_label WHEN 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                   SUM(CASE severity_label WHEN 'Low' THEN 1 ELSE 0 END) AS low_count,
                   SUM(CASE WHEN severity_label IS NULL OR severity_label NOT IN ('Critical','High','Medium','Low') THEN 1 ELSE 0 END) AS unknown_count,
                   COUNT(DISTINCT endpoint_identity) AS affected_endpoint_count,
                   COUNT(DISTINCT vuln_id) AS distinct_cve_count
            FROM vulnerability_history_findings
            {where}
            GROUP BY scan_run_id
            ORDER BY captured_at ASC
            LIMIT ?
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def query_vulnerability_counts_by(paths: Dict[str, Path], group_by: str, limit: int = 10, min_severity: Optional[str] = None, min_score: Optional[float] = None, max_score: Optional[float] = None, endpoint_identities: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    """Top-N groups by finding count, for the Dashboard's top-affected-
    endpoints / top-affected-packages widgets. group_by must be one of
    _VULN_COUNTS_BY_GROUP_COLUMNS's keys -- never string-interpolated from
    raw caller input beyond that allowlist lookup. The optional filter
    kwargs back the Graphs tab's per-widget filters (severity floor, CVE
    score range, and an endpoint_identity allowlist resolved server-side
    from an OS/tag filter -- see resolve_endpoint_identities_for_filter in
    EndpointOpsServer.py, since OS/tags live in a separate JSON store this
    module has no join access to)."""
    col = _VULN_COUNTS_BY_GROUP_COLUMNS.get(group_by)
    if col is None:
        raise ValueError(f"Unsupported group_by: {group_by!r}")
    clauses = []
    params: List[Any] = []
    if min_severity:
        clauses.append(f"{_SEVERITY_RANK_SQL} >= (CASE ? WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END)")
        params.append(min_severity)
    if min_score is not None:
        clauses.append("d.severity_score >= ?")
        params.append(float(min_score))
    if max_score is not None:
        clauses.append("d.severity_score <= ?")
        params.append(float(max_score))
    if endpoint_identities:
        clauses.append(f"f.endpoint_identity IN ({','.join('?' for _ in endpoint_identities)})")
        params.extend(endpoint_identities)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(max(1, min(1000, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"""
            SELECT {col} AS group_value, COUNT(*) AS finding_count,
                   MAX(CASE d.severity_label WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 1 ELSE 0 END) AS severity_rank
            FROM vulnerability_findings f
            LEFT JOIN vulnerability_details d ON d.vuln_id = f.vuln_id
            {where}
            GROUP BY {col}
            ORDER BY finding_count DESC, {col} ASC
            LIMIT ?
            """,
            params,
        ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["severity_label"] = _SEVERITY_RANK_TO_LABEL.get(d.pop("severity_rank"), "Unknown")
            results.append(d)
        return results


def prune_vulnerability_history(paths: Dict[str, Path], retention_days: int) -> int:
    """Deletes vulnerability_history rows older than retention_days. Returns
    the deleted-row count. No-op (returns 0) when retention_days <= 0."""
    if retention_days is None or int(retention_days) <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(retention_days))).astimezone().isoformat(timespec="seconds")
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM vulnerability_history WHERE captured_at < ?", (cutoff,))
        conn.commit()
        return cur.rowcount or 0


CONFORM_OPEN_CASE_STATES = ("open", "resolving", "exhausted")  # not resolved, not dismissed: still waiting for the engine or a person


def count_open_conform_cases(paths: Dict[str, Path]) -> int:
    """Conform cases that are not in a terminal state (Needs review and the states that still need attention)."""
    marks = ",".join("?" for _ in CONFORM_OPEN_CASE_STATES)
    with get_connection(paths) as conn:
        row = conn.execute(f"SELECT COUNT(*) AS n FROM resolution_cases WHERE domain = 'conform' AND state IN ({marks})", CONFORM_OPEN_CASE_STATES).fetchone()
    return int(row["n"])


def list_verified_remediations(paths: Dict[str, Path], limit: int = 5000) -> List[Dict[str, Any]]:
    """Conform remediation runs the engine verified, newest first. Only a verified result counts as fixed:
    an observe-only pass, a failure and a run still in flight are not."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT capability, endpoint_identity, completed_at FROM remediation_runs WHERE state = 'verified' AND completed_at IS NOT NULL ORDER BY completed_at DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
    return [dict(r) for r in rows]


def has_conformance_snapshot(paths: Dict[str, Path], day: str) -> bool:
    with get_connection(paths) as conn:
        return conn.execute("SELECT 1 FROM conformance_history WHERE day = ?", (str(day),)).fetchone() is not None


def record_conformance_snapshot(paths: Dict[str, Path], day: str, counts: Dict[str, Any], captured_at: Optional[str] = None) -> bool:
    """Stores the fleet's conformance counts for one UTC day (YYYY-MM-DD). The first snapshot of a day is kept and a later one
    for the same day is ignored (the primary key does the work, so two readers racing cannot write two). Returns True when a
    row was written."""
    captured_at = captured_at or now_iso()
    with get_connection(paths) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO conformance_history (day, captured_at, total, ok, warning, failed, stale, checks_json, open_cases) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (str(day), captured_at, int(counts.get("total") or 0), int(counts.get("ok") or 0), int(counts.get("warning") or 0),
             int(counts.get("failed") or 0), int(counts.get("stale") or 0), json.dumps(counts.get("checks") or {}, sort_keys=True),
             None if counts.get("open_cases") is None else max(0, int(counts["open_cases"]))),
        )
        conn.commit()
        return (cur.rowcount or 0) == 1


def query_conformance_history(paths: Dict[str, Path], days: int = 30) -> List[Dict[str, Any]]:
    """Daily rows, oldest first, for the last `days` UTC days including today."""
    first = (datetime.now(timezone.utc) - timedelta(days=max(1, int(days)) - 1)).strftime("%Y-%m-%d")
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT day, captured_at, total, ok, warning, failed, stale, checks_json, open_cases FROM conformance_history WHERE day >= ? ORDER BY day ASC",
            (first,),
        ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["checks"] = json.loads(item.pop("checks_json") or "{}")
        except Exception:
            item["checks"] = {}
        out.append(item)
    return out


def prune_conformance_history(paths: Dict[str, Path], retention_days: int) -> int:
    """Deletes daily rows older than retention_days. No-op (returns 0) when retention_days <= 0."""
    if retention_days is None or int(retention_days) <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(retention_days))).strftime("%Y-%m-%d")
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM conformance_history WHERE day < ?", (cutoff,))
        conn.commit()
        return cur.rowcount or 0


def prune_vulnerability_history_findings(paths: Dict[str, Path], retention_days: int) -> int:
    """Deletes vulnerability_history_findings rows older than
    retention_days. Returns the deleted-row count. No-op (returns 0) when
    retention_days <= 0. Shares Retention.VulnerabilityHistoryRetentionDays
    with prune_vulnerability_history() -- this table is derived from that
    one's same scan runs, so there's no reason for it to outlive it."""
    if retention_days is None or int(retention_days) <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(retention_days))).astimezone().isoformat(timespec="seconds")
    with get_connection(paths) as conn:
        cur = conn.execute("DELETE FROM vulnerability_history_findings WHERE captured_at < ?", (cutoff,))
        conn.commit()
        return cur.rowcount or 0


_MAX_DASHBOARDS_PER_USER = 50
_MAX_WIDGETS_PER_DASHBOARD = 50


def _dashboard_row_to_dict(row) -> Dict[str, Any]:
    try:
        widgets = json.loads(row["widgets_json"] or "[]")
    except Exception:
        widgets = []
    return {"id": row["id"], "name": row["name"], "widgets": widgets,
            "created_at": row["created_at"], "updated_at": row["updated_at"]}


def list_dashboard_layouts(paths: Dict[str, Path], username: str) -> List[Dict[str, Any]]:
    """This user's saved Dashboard Graphs-tab layouts, most-recently-updated
    first."""
    username = str(username or "").strip().lower()
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT id, name, widgets_json, created_at, updated_at FROM dashboard_layouts WHERE username = ? ORDER BY updated_at DESC",
            (username,),
        ).fetchall()
        return [_dashboard_row_to_dict(r) for r in rows]


def get_dashboard_layout(paths: Dict[str, Path], username: str, dashboard_id: int) -> Dict[str, Any]:
    """Raises KeyError if dashboard_id doesn't exist or isn't owned by
    username -- the ownership check is in the WHERE clause itself, not
    applied after the fetch, so another user's row is indistinguishable
    from a nonexistent one."""
    username = str(username or "").strip().lower()
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT id, name, widgets_json, created_at, updated_at FROM dashboard_layouts WHERE id = ? AND username = ?",
            (int(dashboard_id), username),
        ).fetchone()
        if row is None:
            raise KeyError(f"Dashboard {dashboard_id} not found for this user.")
        return _dashboard_row_to_dict(row)


def create_dashboard_layout(paths: Dict[str, Path], username: str, name: str, widgets: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Raises ValueError on a blank name, a name collision with an existing
    dashboard of this user's, an oversized widget list, or too many
    dashboards already saved for this user."""
    username = str(username or "").strip().lower()
    name = str(name or "").strip()
    if not name:
        raise ValueError("Dashboard name is required.")
    widgets = widgets or []
    if len(widgets) > _MAX_WIDGETS_PER_DASHBOARD:
        raise ValueError(f"A dashboard can have at most {_MAX_WIDGETS_PER_DASHBOARD} widgets.")
    now = now_iso()
    with get_connection(paths) as conn:
        count = conn.execute("SELECT COUNT(*) AS c FROM dashboard_layouts WHERE username = ?", (username,)).fetchone()["c"]
        if count >= _MAX_DASHBOARDS_PER_USER:
            raise ValueError(f"You already have the maximum of {_MAX_DASHBOARDS_PER_USER} saved dashboards.")
        try:
            cur = conn.execute(
                "INSERT INTO dashboard_layouts (username, name, widgets_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (username, name, json.dumps(widgets), now, now),
            )
        except sqlite3.IntegrityError:
            raise ValueError(f"You already have a dashboard named '{name}'.")
        conn.commit()
        dashboard_id = cur.lastrowid
    return get_dashboard_layout(paths, username, dashboard_id)


def update_dashboard_layout(paths: Dict[str, Path], username: str, dashboard_id: int, name: Optional[str] = None, widgets: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Partial update -- pass name and/or widgets. Used both for renames and
    for routine widget-list saves (add/remove/reorder a widget). Raises
    KeyError if dashboard_id isn't owned by username; ValueError on a blank
    or colliding name, or an oversized widget list."""
    username = str(username or "").strip().lower()
    get_dashboard_layout(paths, username, dashboard_id)  # KeyError if not owned
    sets = ["updated_at = ?"]
    params: List[Any] = [now_iso()]
    if name is not None:
        name = str(name).strip()
        if not name:
            raise ValueError("Dashboard name is required.")
        sets.append("name = ?")
        params.append(name)
    if widgets is not None:
        if len(widgets) > _MAX_WIDGETS_PER_DASHBOARD:
            raise ValueError(f"A dashboard can have at most {_MAX_WIDGETS_PER_DASHBOARD} widgets.")
        sets.append("widgets_json = ?")
        params.append(json.dumps(widgets))
    params.extend([int(dashboard_id), username])
    with get_connection(paths) as conn:
        try:
            conn.execute(f"UPDATE dashboard_layouts SET {', '.join(sets)} WHERE id = ? AND username = ?", params)
        except sqlite3.IntegrityError:
            raise ValueError(f"You already have a dashboard named '{name}'.")
        conn.commit()
    return get_dashboard_layout(paths, username, dashboard_id)


def delete_dashboard_layout(paths: Dict[str, Path], username: str, dashboard_id: int) -> None:
    """Raises KeyError if not found or not owned by username. Also clears
    dashboard_last_used for username if it pointed at this id, so a stale
    pointer never survives a delete."""
    username = str(username or "").strip().lower()
    get_dashboard_layout(paths, username, dashboard_id)  # KeyError if not owned
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM dashboard_layouts WHERE id = ? AND username = ?", (int(dashboard_id), username))
        conn.execute("DELETE FROM dashboard_last_used WHERE username = ? AND dashboard_id = ?", (username, int(dashboard_id)))
        conn.commit()


def set_last_used_dashboard(paths: Dict[str, Path], username: str, dashboard_id: int) -> None:
    """Upserts this user's last-viewed-dashboard pointer. Does not
    re-verify ownership -- callers only ever pass an id they just
    fetched/created for this same username via the functions above."""
    username = str(username or "").strip().lower()
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO dashboard_last_used (username, dashboard_id, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(username) DO UPDATE SET dashboard_id = excluded.dashboard_id, updated_at = excluded.updated_at",
            (username, int(dashboard_id), now_iso()),
        )
        conn.commit()


def get_last_used_dashboard(paths: Dict[str, Path], username: str) -> Optional[int]:
    """None if unset. Does not validate the pointed-to row still exists --
    callers treat a dangling id the same as 'no last-used dashboard' via
    the KeyError raised by get_dashboard_layout."""
    username = str(username or "").strip().lower()
    with get_connection(paths) as conn:
        row = conn.execute("SELECT dashboard_id FROM dashboard_last_used WHERE username = ?", (username,)).fetchone()
        return int(row["dashboard_id"]) if row else None


_MAX_PANEL_LAYOUT_BYTES = 8192  # generous ceiling for a <=~150-panel-id JSON blob; rejects abuse, not legitimate pages


def get_panel_layout(paths: Dict[str, Path], username: str, page: str) -> Optional[Dict[str, Any]]:
    """Returns {"order":[...],"spans":{...},"updated_at":...} or None if this
    user has never customized this page (the 'default layout' case)."""
    username = str(username or "").strip().lower()
    page = str(page or "").strip()
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT layout_json, updated_at FROM panel_layouts WHERE username = ? AND page = ?",
            (username, page),
        ).fetchone()
    if row is None:
        return None
    try:
        layout = json.loads(row["layout_json"])
    except Exception:
        return None
    if not isinstance(layout, dict):
        return None
    return {"order": layout.get("order") or [], "spans": layout.get("spans") or {}, "updated_at": row["updated_at"]}


def save_panel_layout(paths: Dict[str, Path], username: str, page: str, order: List[str], spans: Dict[str, int]) -> Dict[str, Any]:
    """Upserts this user's layout for one page. Raises ValueError on an
    oversized or malformed payload -- caller (EndpointOpsServer.py) is
    expected to have already validated page against the known tabpanel set
    and spans' values against {1,2,3}; this is the second, storage-side
    backstop."""
    username = str(username or "").strip().lower()
    page = str(page or "").strip()
    if not page:
        raise ValueError("page is required.")
    order = [str(x)[:200] for x in (order or [])][:200]
    spans = {str(k)[:200]: int(v) for k, v in (spans or {}).items() if int(v) in (1, 2, 3)}
    payload = json.dumps({"order": order, "spans": spans}, separators=(",", ":"))
    if len(payload) > _MAX_PANEL_LAYOUT_BYTES:
        raise ValueError("Layout is too large.")
    now = now_iso()
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO panel_layouts (username, page, layout_json, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(username, page) DO UPDATE SET layout_json = excluded.layout_json, updated_at = excluded.updated_at",
            (username, page, payload, now),
        )
        conn.commit()
    return {"order": order, "spans": spans, "updated_at": now}


def reset_panel_layout(paths: Dict[str, Path], username: str, page: str) -> None:
    """Deletes this user's saved layout for one page, if any. Not an error
    if there wasn't one -- reset-to-default on an already-default page is a
    no-op, not a failure."""
    username = str(username or "").strip().lower()
    page = str(page or "").strip()
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM panel_layouts WHERE username = ? AND page = ?", (username, page))
        conn.commit()


_PREFS_PAGE = "__prefs__"  # reserved page key in panel_layouts; never a real tab (the server's page whitelist rejects it)
_PREF_LIST_MAX = {"pins": 12, "recents": 10}
_PREF_SNOOZE_MAX = 200
_PREF_DISCLOSE_MAX = 64
_PREF_DISCLOSE_KEY_MAX = 60
_PREF_DENSITY_VALUES = ("comfortable", "compact")  # anything else is dropped, so the stored value is always one of these
_PREF_VIEWS_MAX = 40


def _prefs_owner(provider: str, username: str) -> str:
    """Preferences are keyed by sign-in provider AND name, so a local 'bob' and an LDAP or SSO 'bob' never share a row."""
    provider = str(provider or "local").strip().lower() or "local"
    return provider + ":" + str(username or "").strip().lower()


def _clean_ids(value: Any, limit: int) -> List[str]:
    out: List[str] = []
    for x in value if isinstance(value, list) else []:
        x = str(x).strip()[:120]
        if x and x not in out:
            out.append(x)
        if len(out) >= limit:
            break
    return out


def clean_admin_preferences(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Whitelists and bounds every preference key. Unknown keys are dropped, so the store cannot become a free-form blob."""
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {}
    for key, limit in _PREF_LIST_MAX.items():
        if key in raw:
            out[key] = _clean_ids(raw.get(key), limit)
    if "simple" in raw:
        out["simple"] = bool(raw.get("simple"))
    if "lastVisit" in raw:
        v = str(raw.get("lastVisit") or "").strip()[:40]
        out["lastVisit"] = v
    if raw.get("density") in _PREF_DENSITY_VALUES:
        out["density"] = raw["density"]
    if "setupDismissed" in raw:
        out["setupDismissed"] = bool(raw.get("setupDismissed"))
    if "tourDeclined" in raw:
        out["tourDeclined"] = bool(raw.get("tourDeclined"))
    if "snoozed" in raw and isinstance(raw.get("snoozed"), dict):
        out["snoozed"] = {str(k)[:120]: str(v)[:40] for k, v in list(raw["snoozed"].items())[:_PREF_SNOOZE_MAX]}
    if "disclose" in raw and isinstance(raw.get("disclose"), dict):
        # page id -> expanded ("Show more" open). Keys are short non-empty strings, values must be real booleans.
        disclose: Dict[str, bool] = {}
        for k, v in list(raw["disclose"].items()):
            key = str(k).strip()[:_PREF_DISCLOSE_KEY_MAX] if isinstance(k, str) else ""
            if key and isinstance(v, bool) and (key in disclose or len(disclose) < _PREF_DISCLOSE_MAX):
                disclose[key] = v
        out["disclose"] = disclose
    if "views" in raw and isinstance(raw.get("views"), list):
        views = []
        for v in raw["views"][:_PREF_VIEWS_MAX]:
            if isinstance(v, dict) and str(v.get("name") or "").strip():
                views.append({"name": str(v["name"]).strip()[:80], "page": str(v.get("page") or "")[:60],
                              "state": str(v.get("state") or "")[:1000], "pin": bool(v.get("pin"))})
        out["views"] = views
    return out


def get_admin_preferences(paths: Dict[str, Path], provider: str, username: str) -> Dict[str, Any]:
    owner = _prefs_owner(provider, username)
    with get_connection(paths) as conn:
        row = conn.execute("SELECT layout_json FROM panel_layouts WHERE username = ? AND page = ?", (owner, _PREFS_PAGE)).fetchone()
    if row is None:
        return {}
    try:
        data = json.loads(row["layout_json"])
    except Exception:
        return {}
    return clean_admin_preferences(data)


def save_admin_preferences(paths: Dict[str, Path], provider: str, username: str, changes: Dict[str, Any]) -> Dict[str, Any]:
    """Merges the supplied keys into this admin's stored preferences (keys not supplied are kept) and returns the result."""
    owner = _prefs_owner(provider, username)
    merged = get_admin_preferences(paths, provider, username)
    merged.update(clean_admin_preferences(changes))
    payload = json.dumps(merged, separators=(",", ":"))
    if len(payload) > _MAX_PANEL_LAYOUT_BYTES * 2:
        raise ValueError("Preferences are too large.")
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO panel_layouts (username, page, layout_json, updated_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(username, page) DO UPDATE SET layout_json = excluded.layout_json, updated_at = excluded.updated_at",
            (owner, _PREFS_PAGE, payload, now_iso()),
        )
        conn.commit()
    return merged


def get_cached_vulnerability_detail_ids(paths: Dict[str, Path], vuln_ids: List[str]) -> set:
    """Returns the subset of vuln_ids already present in the details cache
    -- callers use this to skip re-fetching from OSV for IDs already known."""
    if not vuln_ids:
        return set()
    with get_connection(paths) as conn:
        placeholders = ",".join("?" for _ in vuln_ids)
        rows = conn.execute(
            f"SELECT vuln_id FROM vulnerability_details WHERE vuln_id IN ({placeholders})",
            list(vuln_ids),
        ).fetchall()
        return {row["vuln_id"] for row in rows}


def upsert_vulnerability_detail(paths: Dict[str, Path], vuln_id: str, cve_id: str, severity: str, summary: str, references: Optional[List[Any]], severity_label: str = "", severity_score: Optional[float] = None, fixed_versions_json: str = "", merge_fixed_versions: bool = False) -> None:
    """merge_fixed_versions=True merges fixed_versions_json into whatever is
    already cached for this vuln_id instead of overwriting it -- needed by
    the MSRC (Windows OS) scan phase, which upserts once per (product, CVE)
    catalog row: the same CVE can affect several Windows products with
    different FixedBuilds, and a blind overwrite would silently drop every
    product but the last one scanned this run. OSV callers build their
    complete per-CVE map from a single API response and don't need this.
    An empty fixed_versions_json never erases what is cached: a source that
    found no fix says nothing about a fix another source recorded for the
    same CVE (a Windows CVE also listed in NVD without a range would otherwise
    wipe its MSRC fixed build).

    references=None means "leave whatever references_json is already cached
    for this vuln_id untouched" (only meaningful on an UPDATE -- a genuinely
    new row still gets '[]', never a raw NULL, since the column is NOT
    NULL). MSRC passes None here since it never has reference data of its
    own; otherwise its every-scan upsert would blank out OSV/NVD-sourced
    references_json for the same cve_id (cve_id is the
    shared key across scan sources). references=[] (or a populated list) means
    "explicitly overwrite"."""
    vuln_id = str(vuln_id or "").strip()
    if not vuln_id:
        return
    with get_connection(paths) as conn:
        if not fixed_versions_json or merge_fixed_versions:
            existing = conn.execute("SELECT fixed_versions_json FROM vulnerability_details WHERE vuln_id = ?", (vuln_id,)).fetchone()
            if not fixed_versions_json:
                fixed_versions_json = str(existing["fixed_versions_json"] or "") if existing else ""
            elif existing and existing["fixed_versions_json"]:
                try:
                    merged = json.loads(existing["fixed_versions_json"])
                except Exception:
                    merged = {}
                try:
                    merged.update(json.loads(fixed_versions_json))
                    fixed_versions_json = json.dumps(merged)
                except Exception:
                    pass
        references_json_value = json.dumps(list(references)) if references is not None else "[]"
        # When references is None the SET clause omits references_json, so ON CONFLICT DO UPDATE leaves the column untouched;
        # VALUES(...) still supplies '[]' for a fresh INSERT. COALESCE on the VALUES slot would not work: excluded.references_json
        # would always be non-NULL.
        references_set_clause = "references_json = excluded.references_json," if references is not None else ""
        conn.execute(
            f"""
            INSERT INTO vulnerability_details (vuln_id, cve_id, severity, summary, references_json, fetched_at, severity_label, severity_score, fixed_versions_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(vuln_id) DO UPDATE SET
                cve_id = excluded.cve_id,
                severity = excluded.severity,
                summary = excluded.summary,
                {references_set_clause}
                fetched_at = excluded.fetched_at,
                severity_label = excluded.severity_label,
                severity_score = excluded.severity_score,
                fixed_versions_json = excluded.fixed_versions_json
            """,
            (vuln_id, str(cve_id or "").strip(), str(severity or "").strip(), str(summary or "").strip(), references_json_value, now_iso(), str(severity_label or "").strip() or None, severity_score, str(fixed_versions_json or "").strip() or None),
        )


def list_vulnerability_details_missing_severity_label(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Cached details fetched before severity_label/severity_score existed
    (or a fresh 0.30-and-earlier install upgrading in place). Backfilling
    these is purely local -- the raw `severity` text OSV already returned
    is still cached, so no new OSV network call is needed."""
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT vuln_id, severity FROM vulnerability_details WHERE severity_label IS NULL").fetchall()
        return [dict(r) for r in rows]


def update_vulnerability_detail_severity(paths: Dict[str, Path], vuln_id: str, severity_label: str, severity_score: Optional[float]) -> None:
    vuln_id = str(vuln_id or "").strip()
    if not vuln_id:
        return
    with get_connection(paths) as conn:
        conn.execute(
            "UPDATE vulnerability_details SET severity_label = ?, severity_score = ? WHERE vuln_id = ?",
            (str(severity_label or "").strip() or None, severity_score, vuln_id),
        )


def list_vulnerability_details_missing_fixed_versions(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Cached details fetched before fixed_versions_json existed. Unlike the
    severity backfill, this genuinely needs a new OSV call per row -- only
    cve_id/severity/summary/references were ever persisted from the full
    OSV detail object, the affected[]/ranges[] fix-version data was
    discarded after use the first time."""
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT vuln_id FROM vulnerability_details WHERE fixed_versions_json IS NULL AND vuln_id NOT IN (SELECT cve_id FROM vuln_kb_cves)").fetchall()
        return [dict(r) for r in rows]


def update_vulnerability_detail_fixed_versions(paths: Dict[str, Path], vuln_id: str, fixed_versions_json: str) -> None:
    vuln_id = str(vuln_id or "").strip()
    if not vuln_id:
        return
    with get_connection(paths) as conn:
        conn.execute(
            "UPDATE vulnerability_details SET fixed_versions_json = ? WHERE vuln_id = ?",
            (str(fixed_versions_json or "").strip() or None, vuln_id),
        )


def get_fetched_msrc_months(paths: Dict[str, Path]) -> set:
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT month FROM msrc_catalog_months_fetched").fetchall()
        return {row["month"] for row in rows}


def mark_msrc_month_fetched(paths: Dict[str, Path], month: str) -> None:
    month = str(month or "").strip()
    if not month:
        return
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO msrc_catalog_months_fetched (month, fetched_at) VALUES (?, ?) "
            "ON CONFLICT(month) DO UPDATE SET fetched_at = excluded.fetched_at",
            (month, now_iso()),
        )


def replace_msrc_catalog_entries_for_month(paths: Dict[str, Path], month: str, entries: List[Dict[str, Any]]) -> None:
    """Entries is a list of {product_id, product_name, cve_id, kb_id,
    fixed_build, severity, severity_label, severity_score, title}. A month's
    CVRF document is sometimes revised in place (see RevisionHistory in the
    real API response), so re-fetching an already-cached month replaces its
    rows outright rather than accumulating duplicates alongside the unique
    (product_id, cve_id) index, which only guards across different months'
    entries for the same product+CVE pair, not within one re-fetch."""
    month = str(month or "").strip()
    if not month:
        return
    fetched_at = now_iso()
    with get_connection(paths) as conn:
        conn.execute("DELETE FROM msrc_patch_catalog WHERE catalog_month = ?", (month,))
        rows = [
            (
                str(e.get("product_id") or "").strip(),
                str(e.get("product_name") or "").strip(),
                str(e.get("cve_id") or "").strip(),
                str(e.get("kb_id") or "").strip() or None,
                str(e.get("fixed_build") or "").strip(),
                str(e.get("severity") or "").strip() or None,
                str(e.get("severity_label") or "").strip() or None,
                e.get("severity_score"),
                str(e.get("title") or "").strip() or None,
                month,
                fetched_at,
            )
            for e in entries
            if e.get("product_id") and e.get("cve_id") and e.get("fixed_build")
        ]
        if rows:
            conn.executemany(
                """
                INSERT INTO msrc_patch_catalog
                    (product_id, product_name, cve_id, kb_id, fixed_build, severity, severity_label, severity_score, title, catalog_month, fetched_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(product_id, cve_id) DO UPDATE SET
                    product_name = excluded.product_name,
                    kb_id = excluded.kb_id,
                    fixed_build = excluded.fixed_build,
                    severity = excluded.severity,
                    severity_label = excluded.severity_label,
                    severity_score = excluded.severity_score,
                    title = excluded.title,
                    catalog_month = excluded.catalog_month,
                    fetched_at = excluded.fetched_at
                """,
                rows,
            )


def msrc_windows_product_fixed_builds(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Every Windows product name in the cached MSRC catalogue with each distinct fixed build it carries and how many
    rows name it. The server derives which build number belongs to which product from this, so a new Windows release is
    matched as soon as Microsoft lists it."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT product_name, fixed_build, COUNT(*) AS n FROM msrc_patch_catalog "
            "WHERE product_name LIKE 'Windows%' AND fixed_build LIKE '10.0.%' GROUP BY product_name, fixed_build"
        ).fetchall()
        return [dict(r) for r in rows]


def query_msrc_catalog_for_product_name(paths: Dict[str, Path], product_name: str) -> List[Dict[str, Any]]:
    product_name = str(product_name or "").strip()
    if not product_name:
        return []
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT product_id, product_name, cve_id, kb_id, fixed_build, severity, severity_label, severity_score, title "
            "FROM msrc_patch_catalog WHERE product_name = ?",
            (product_name,),
        ).fetchall()
        return [dict(r) for r in rows]


def is_nvd_lookup_fresh(paths: Dict[str, Path], vendor: str, product: str, version: str, cache_days: int) -> bool:
    """True if this exact (vendor, product, version) CPE was already queried
    against NVD within the last `cache_days` -- lets run_vulnerability_scan()
    skip a real network call (NVD's cpeName endpoint is rate-limited and has
    no batch mode, unlike OSV's querybatch) for a curated package/version an
    earlier scan already resolved."""
    vendor, product, version = str(vendor or "").strip(), str(product or "").strip(), str(version or "").strip()
    if not (vendor and product and version):
        return False
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT fetched_at FROM nvd_cpe_lookups WHERE vendor = ? AND product = ? AND version = ?",
            (vendor, product, version),
        ).fetchone()
        if row is None:
            return False
        try:
            fetched_at = datetime.fromisoformat(row["fetched_at"])
        except ValueError:
            return False
        age_days = (datetime.now(timezone.utc).astimezone() - fetched_at).total_seconds() / 86400.0
        return age_days < max(1, cache_days)


def record_nvd_lookup(paths: Dict[str, Path], vendor: str, product: str, version: str, cve_ids: List[str]) -> None:
    """Stamps this (vendor, product, version) CPE as freshly looked up and
    replaces its match rows outright -- a re-query naturally reflects NVD's
    current state (a CVE analysis can itself be revised/withdrawn), so
    accumulating stale matches alongside new ones would be wrong."""
    vendor, product, version = str(vendor or "").strip(), str(product or "").strip(), str(version or "").strip()
    if not (vendor and product and version):
        return
    fetched_at = now_iso()
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO nvd_cpe_lookups (vendor, product, version, fetched_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(vendor, product, version) DO UPDATE SET fetched_at = excluded.fetched_at",
            (vendor, product, version, fetched_at),
        )
        conn.execute(
            "DELETE FROM nvd_cpe_lookup_matches WHERE vendor = ? AND product = ? AND version = ?",
            (vendor, product, version),
        )
        rows = [(vendor, product, version, str(cve_id or "").strip()) for cve_id in cve_ids if str(cve_id or "").strip()]
        if rows:
            conn.executemany(
                "INSERT OR IGNORE INTO nvd_cpe_lookup_matches (vendor, product, version, cve_id) VALUES (?, ?, ?, ?)",
                rows,
            )


def get_nvd_lookup_matches(paths: Dict[str, Path], vendor: str, product: str, version: str) -> List[str]:
    vendor, product, version = str(vendor or "").strip(), str(product or "").strip(), str(version or "").strip()
    if not (vendor and product and version):
        return []
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT cve_id FROM nvd_cpe_lookup_matches WHERE vendor = ? AND product = ? AND version = ?",
            (vendor, product, version),
        ).fetchall()
        return [row["cve_id"] for row in rows]


# --- Vulnerability engine: software inventory, range cache, cases --------------

def _clean(value: Any) -> str:
    return str(value if value is not None else "").strip()


def sync_software_inventory(paths: Dict[str, Path], snapshot: List[Dict[str, Any]]) -> Dict[str, int]:
    """Brings software_products/software_product_versions in line with the
    estate's current InstalledSoftware, writing only what differs.

    snapshot is a list of {name_key, display_name, platform, versions:
    {version: endpoint_count}, endpoint_count}. A product that is absent from
    the snapshot is not deleted from the products table (its identity and
    history stay); its endpoint_count goes to 0 and its version rows are
    removed, so "which versions are in the estate now" is always exact.
    Identity columns are not touched here -- see set_software_product_identity."""
    seen_at = now_iso()
    counts = {"products_added": 0, "versions_added": 0, "versions_removed": 0, "rows_updated": 0, "unchanged": 0}
    wanted: Dict[str, Dict[str, Any]] = {}
    for item in snapshot:
        key = _clean(item.get("name_key"))
        if key:
            wanted[key] = item
    with get_connection(paths) as conn:
        products = {r["name_key"]: r for r in conn.execute("SELECT name_key, display_name, platform, endpoint_count, publisher FROM software_products").fetchall()}
        versions: Dict[str, Dict[str, Any]] = {}
        for r in conn.execute("SELECT name_key, version, endpoint_count FROM software_product_versions").fetchall():
            versions.setdefault(r["name_key"], {})[r["version"]] = r["endpoint_count"]
        for key, item in wanted.items():
            display = _clean(item.get("display_name")) or key
            platform = _clean(item.get("platform"))
            publisher = _clean(item.get("publisher"))[:200]
            count = int(item.get("endpoint_count") or 0)
            row = products.get(key)
            if row is None:
                conn.execute(
                    "INSERT INTO software_products (name_key, display_name, platform, endpoint_count, first_seen_at, last_seen_at, publisher) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (key, display, platform, count, seen_at, seen_at, publisher),
                )
                counts["products_added"] += 1
            elif row["endpoint_count"] != count or row["display_name"] != display or row["platform"] != platform or (publisher and row["publisher"] != publisher):
                conn.execute(
                    "UPDATE software_products SET display_name = ?, platform = ?, endpoint_count = ?, last_seen_at = ?, publisher = CASE WHEN ? != '' THEN ? ELSE publisher END WHERE name_key = ?",
                    (display, platform, count, seen_at, publisher, publisher, key),
                )
                counts["rows_updated"] += 1
            else:
                counts["unchanged"] += 1
            have = versions.get(key, {})
            current = {_clean(v): int(c) for v, c in (item.get("versions") or {}).items()}
            for version, vcount in current.items():
                if version not in have:
                    conn.execute(
                        "INSERT INTO software_product_versions (name_key, version, endpoint_count, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
                        (key, version, vcount, seen_at, seen_at),
                    )
                    counts["versions_added"] += 1
                elif have[version] != vcount:
                    conn.execute(
                        "UPDATE software_product_versions SET endpoint_count = ?, last_seen_at = ? WHERE name_key = ? AND version = ?",
                        (vcount, seen_at, key, version),
                    )
                    counts["rows_updated"] += 1
            for version in set(have) - set(current):
                conn.execute("DELETE FROM software_product_versions WHERE name_key = ? AND version = ?", (key, version))
                counts["versions_removed"] += 1
        for key, row in products.items():
            if key not in wanted and row["endpoint_count"] != 0:
                conn.execute("UPDATE software_products SET endpoint_count = 0 WHERE name_key = ?", (key,))
                conn.execute("DELETE FROM software_product_versions WHERE name_key = ?", (key,))
                counts["rows_updated"] += 1
    return counts


def set_software_product_identity(paths: Dict[str, Path], name_key: str, cpe_vendor: str, cpe_product: str, identity_status: str) -> bool:
    """Writes a product's identity only if it differs. Returns True if it changed."""
    name_key = _clean(name_key)
    if not name_key:
        return False
    cpe_vendor, cpe_product, identity_status = _clean(cpe_vendor), _clean(cpe_product), _clean(identity_status) or "unmapped"
    with get_connection(paths) as conn:
        row = conn.execute("SELECT cpe_vendor, cpe_product, identity_status FROM software_products WHERE name_key = ?", (name_key,)).fetchone()
        if row is None:
            return False
        if (row["cpe_vendor"], row["cpe_product"], row["identity_status"]) == (cpe_vendor, cpe_product, identity_status):
            return False
        conn.execute(
            "UPDATE software_products SET cpe_vendor = ?, cpe_product = ?, identity_status = ? WHERE name_key = ?",
            (cpe_vendor, cpe_product, identity_status, name_key),
        )
        return True


def set_software_product_identities(paths: Dict[str, Path], identities: List[Tuple[str, str, str, str]]) -> int:
    """Batch form of set_software_product_identity: one connection, one read of
    the current identities, a write only for each that differs. Returns how many
    changed. identities is [(name_key, cpe_vendor, cpe_product, identity_status)]."""
    changed = 0
    with get_connection(paths) as conn:
        current = {r["name_key"]: (r["cpe_vendor"], r["cpe_product"], r["identity_status"])
                   for r in conn.execute("SELECT name_key, cpe_vendor, cpe_product, identity_status FROM software_products").fetchall()}
        for name_key, vendor, product, status in identities:
            name_key, vendor, product, status = _clean(name_key), _clean(vendor), _clean(product), _clean(status) or "unmapped"
            if name_key not in current or current[name_key] == (vendor, product, status):
                continue
            conn.execute(
                "UPDATE software_products SET cpe_vendor = ?, cpe_product = ?, identity_status = ? WHERE name_key = ?",
                (vendor, product, status, name_key),
            )
            changed += 1
    return changed


def _suggestion_name(suggestion: Any) -> str:
    """'vendor:product' of the closest dictionary candidate the engine found but was not sure enough to accept."""
    if isinstance(suggestion, dict) and suggestion.get("vendor") and suggestion.get("product"):
        return f"{_clean(suggestion['vendor'])}:{_clean(suggestion['product'])}"
    return ""


_CLOSEST_IN_CAUSE = re.compile(r"closest NVD product is ([^\s:()]+:[^\s()]+) \((\d{1,3})% match\)")


def unresolved_best_guess(row: Dict[str, Any]) -> Tuple[str, Optional[float]]:
    """The closest NVD product for an unresolved software row and how sure the engine was, from one source for both the
    'Closest match' and 'Why not identified' columns. The stored guess wins; a row written before the guess was stored
    carries it only inside its cause sentence, so it is read from there rather than shown as 'no close match'."""
    guess = _clean(row.get("identity_best_guess"))
    confidence = row.get("identity_confidence")
    if not guess:
        found = _CLOSEST_IN_CAUSE.search(_clean(row.get("identity_cause")))
        if found:
            guess = found.group(1)
            if confidence in (None, ""):
                confidence = int(found.group(2)) / 100.0
    return guess, (confidence if guess else None)


def set_software_product_resolution(paths: Dict[str, Path], name_key: str, decision: Dict[str, Any]) -> bool:
    """Writes the outcome of one identity resolution: the identity, where it came from, how sure the engine is, and for a
    product that could not be resolved the plain-language cause and next action, plus the retry bookkeeping. Returns True
    if anything changed."""
    name_key = _clean(name_key)
    if not name_key:
        return False
    values = {
        "cpe_vendor": _clean(decision.get("vendor")), "cpe_product": _clean(decision.get("product")),
        "identity_status": _clean(decision.get("status")) or "unmapped", "identity_source": _clean(decision.get("source")),
        "identity_confidence": decision.get("confidence"), "identity_cause": _clean(decision.get("cause"))[:600],
        "identity_next_action": _clean(decision.get("next_action"))[:600], "identity_attempts": int(decision.get("attempts") or 0),
        "identity_next_attempt_at": _clean(decision.get("next_attempt_at")), "catalogue_id": _clean(decision.get("catalogue_id")),
        "identity_best_guess": _clean(decision.get("best_guess")) or _suggestion_name(decision.get("suggestion")),
    }
    with get_connection(paths) as conn:
        row = conn.execute("SELECT * FROM software_products WHERE name_key = ?", (name_key,)).fetchone()
        if row is None:
            return False
        if all(row[k] == v for k, v in values.items()):
            return False
        conn.execute(
            "UPDATE software_products SET " + ", ".join(f"{k} = ?" for k in values) + " WHERE name_key = ?",
            list(values.values()) + [name_key],
        )
        return True


def software_identity_map(paths: Dict[str, Path]) -> Dict[str, Dict[str, Any]]:
    """name_key -> identity row for every product, for the scan to resolve an installed entry to its CPE identity."""
    with get_connection(paths) as conn:
        return {r["name_key"]: dict(r) for r in conn.execute("SELECT * FROM software_products").fetchall()}


def list_unresolved_software(paths: Dict[str, Path], limit: int = 50) -> List[Dict[str, Any]]:
    """Products present in the estate that the engine could not identify or version, with the cause and next action,
    most widely installed first."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT name_key, display_name, publisher, identity_status, identity_cause, identity_next_action, identity_confidence, identity_best_guess, "
            "identity_attempts, identity_next_attempt_at, endpoint_count FROM software_products "
            "WHERE endpoint_count > 0 AND identity_status IN ('candidate', 'unmapped', 'no-match', 'no-version') "
            "ORDER BY endpoint_count DESC, name_key LIMIT ?", (max(1, int(limit)),)).fetchall()
        return [dict(r) for r in rows]


def list_excluded_software(paths: Dict[str, Path], limit: int = 200) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT name_key, display_name, publisher, identity_cause, identity_next_action, endpoint_count FROM software_products "
            "WHERE endpoint_count > 0 AND identity_status = 'excluded' ORDER BY endpoint_count DESC, name_key LIMIT ?", (max(1, int(limit)),)).fetchall()
        return [dict(r) for r in rows]


def list_software_products(paths: Dict[str, Path], identity_status: Optional[str] = None, only_present: bool = False) -> List[Dict[str, Any]]:
    clauses, args = [], []
    if identity_status:
        clauses.append("identity_status = ?")
        args.append(identity_status)
    if only_present:
        clauses.append("endpoint_count > 0")
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with get_connection(paths) as conn:
        rows = conn.execute(f"SELECT * FROM software_products{where} ORDER BY endpoint_count DESC, name_key", args).fetchall()
        return [dict(r) for r in rows]


def list_software_product_versions(paths: Dict[str, Path], name_key: str) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT * FROM software_product_versions WHERE name_key = ? ORDER BY version", (_clean(name_key),)).fetchall()
        return [dict(r) for r in rows]


def identified_cpe_products(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Distinct (cpe_vendor, cpe_product) pairs for software that is identified
    and still present in the estate -- the set the range cache has to hold."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT cpe_vendor, cpe_product, COUNT(*) AS inventory_entries, SUM(endpoint_count) AS endpoint_count "
            "FROM software_products WHERE identity_status IN ('curated', 'auto') AND cpe_vendor != '' AND cpe_product != '' AND endpoint_count > 0 "
            "GROUP BY cpe_vendor, cpe_product ORDER BY endpoint_count DESC, cpe_vendor, cpe_product"
        ).fetchall()
        return [dict(r) for r in rows]


def get_vuln_kb_product(paths: Dict[str, Path], cpe_vendor: str, cpe_product: str) -> Optional[Dict[str, Any]]:
    with get_connection(paths) as conn:
        row = conn.execute("SELECT * FROM vuln_kb_products WHERE cpe_vendor = ? AND cpe_product = ?", (_clean(cpe_vendor), _clean(cpe_product))).fetchone()
        return dict(row) if row else None


def list_vuln_kb_products(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM vuln_kb_products ORDER BY cpe_vendor, cpe_product").fetchall()]


def record_vuln_kb_attempt(paths: Dict[str, Path], cpe_vendor: str, cpe_product: str, ok: bool, mode: str, error: str = "") -> None:
    """A success moves last_synced_at; a failure moves only last_attempt_at and
    last_error, so what the product already holds stays usable."""
    cpe_vendor, cpe_product = _clean(cpe_vendor), _clean(cpe_product)
    at = now_iso()
    with get_connection(paths) as conn:
        conn.execute("INSERT OR IGNORE INTO vuln_kb_products (cpe_vendor, cpe_product) VALUES (?, ?)", (cpe_vendor, cpe_product))
        if ok:
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM vuln_kb_cves WHERE cpe_vendor = ? AND cpe_product = ?", (cpe_vendor, cpe_product)
            ).fetchone()["n"]
            conn.execute(
                "UPDATE vuln_kb_products SET last_synced_at = ?, last_attempt_at = ?, last_status = 'ok', last_error = '', last_mode = ?, cve_count = ? "
                "WHERE cpe_vendor = ? AND cpe_product = ?",
                (at, at, _clean(mode), int(count), cpe_vendor, cpe_product),
            )
        else:
            conn.execute(
                "UPDATE vuln_kb_products SET last_attempt_at = ?, last_status = 'error', last_error = ?, last_mode = ? WHERE cpe_vendor = ? AND cpe_product = ?",
                (at, _clean(error)[:500], _clean(mode), cpe_vendor, cpe_product),
            )


def store_vuln_kb_cves(paths: Dict[str, Path], cpe_vendor: str, cpe_product: str, cves: List[Dict[str, Any]], replace_all: bool) -> Dict[str, int]:
    """cves: [{cve_id, last_modified, vuln_status, description, ranges: [...]}].
    Each CVE's ranges for this product are replaced as a unit. replace_all=True
    (a first or full sync) also removes CVEs the source no longer lists for this
    product; an incremental sync only merges."""
    cpe_vendor, cpe_product = _clean(cpe_vendor), _clean(cpe_product)
    fetched_at = now_iso()
    stored = removed = 0
    with get_connection(paths) as conn:
        keep = set()
        for cve in cves:
            cve_id = _clean(cve.get("cve_id"))
            if not cve_id:
                continue
            keep.add(cve_id)
            conn.execute(
                "INSERT INTO vuln_kb_cves (cve_id, cpe_vendor, cpe_product, last_modified, vuln_status, description, fetched_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(cve_id, cpe_vendor, cpe_product) DO UPDATE SET last_modified = excluded.last_modified, "
                "vuln_status = excluded.vuln_status, description = excluded.description, fetched_at = excluded.fetched_at",
                (cve_id, cpe_vendor, cpe_product, _clean(cve.get("last_modified")), _clean(cve.get("vuln_status")), _clean(cve.get("description"))[:4000], fetched_at),
            )
            conn.execute("DELETE FROM vuln_kb_ranges WHERE cve_id = ? AND cpe_vendor = ? AND cpe_product = ?", (cve_id, cpe_vendor, cpe_product))
            for r in cve.get("ranges") or []:
                conn.execute(
                    "INSERT INTO vuln_kb_ranges (cve_id, cpe_vendor, cpe_product, criteria, exact_version, start_including, start_excluding, "
                    "end_including, end_excluding, component_hint, node_operator) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (cve_id, cpe_vendor, cpe_product, _clean(r.get("criteria")), _clean(r.get("exact_version")), _clean(r.get("start_including")),
                     _clean(r.get("start_excluding")), _clean(r.get("end_including")), _clean(r.get("end_excluding")),
                     _clean(r.get("component_hint")), _clean(r.get("node_operator"))),
                )
            stored += 1
        if replace_all:
            existing = [r["cve_id"] for r in conn.execute(
                "SELECT cve_id FROM vuln_kb_cves WHERE cpe_vendor = ? AND cpe_product = ?", (cpe_vendor, cpe_product)).fetchall()]
            for cve_id in existing:
                if cve_id not in keep:
                    conn.execute("DELETE FROM vuln_kb_cves WHERE cve_id = ? AND cpe_vendor = ? AND cpe_product = ?", (cve_id, cpe_vendor, cpe_product))
                    conn.execute("DELETE FROM vuln_kb_ranges WHERE cve_id = ? AND cpe_vendor = ? AND cpe_product = ?", (cve_id, cpe_vendor, cpe_product))
                    removed += 1
    return {"stored": stored, "removed": removed}


def list_vuln_kb_ranges(paths: Dict[str, Path], cpe_vendor: str, cpe_product: str) -> Dict[str, List[Dict[str, Any]]]:
    """Every cached range for a product, grouped by CVE id."""
    cpe_vendor, cpe_product = _clean(cpe_vendor), _clean(cpe_product)
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    with get_connection(paths) as conn:
        for r in conn.execute("SELECT cve_id FROM vuln_kb_cves WHERE cpe_vendor = ? AND cpe_product = ? ORDER BY cve_id", (cpe_vendor, cpe_product)).fetchall():
            grouped[r["cve_id"]] = []
        descriptions = {r["cve_id"]: r["description"] for r in conn.execute(
            "SELECT cve_id, description FROM vuln_kb_cves WHERE cpe_vendor = ? AND cpe_product = ?", (cpe_vendor, cpe_product)).fetchall()}
        for r in conn.execute("SELECT * FROM vuln_kb_ranges WHERE cpe_vendor = ? AND cpe_product = ? ORDER BY id", (cpe_vendor, cpe_product)).fetchall():
            row = dict(r)
            row["description"] = descriptions.get(r["cve_id"], "")
            grouped.setdefault(r["cve_id"], []).append(row)
    return grouped


SOURCE_NAMES = ("vendor", "cve5-cna", "cve5-adp", "vulncheck")


def store_vuln_source_result(paths: Dict[str, Path], cve_id: str, fetch_key: str, status: str, cpe_vendor: str, cpe_product: str,
                             rows_by_source: Dict[str, List[Dict[str, Any]]], detail: str = "", sources: Tuple[str, ...] = ()) -> None:
    """Replaces what one read holds for one CVE and one product and records it under fetch_key. sources names the rows that
    read owns (default: all of them); other reads' rows are left alone. An error keeps the previous rows."""
    cve_id, fetch_key, cpe_vendor, cpe_product = _clean(cve_id), _clean(fetch_key), _clean(cpe_vendor), _clean(cpe_product)
    if not cve_id or not fetch_key:
        return
    owned = tuple(sources) or SOURCE_NAMES
    with get_connection(paths) as conn:
        if status != "error":
            conn.execute("DELETE FROM vuln_source_ranges WHERE cve_id = ? AND cpe_vendor = ? AND cpe_product = ? AND source IN (%s)"
                         % ",".join("?" for _ in owned), (cve_id, cpe_vendor, cpe_product, *owned))
            for source, rows in rows_by_source.items():
                for row in rows:
                    conn.execute(
                        "INSERT INTO vuln_source_ranges (cve_id, cpe_vendor, cpe_product, source, criteria, exact_version, start_including, start_excluding, "
                        "end_including, end_excluding, component_hint, node_operator) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (cve_id, cpe_vendor, cpe_product, _clean(source), str(row.get("criteria") or ""), str(row.get("exact_version") or ""),
                         str(row.get("start_including") or ""), str(row.get("start_excluding") or ""), str(row.get("end_including") or ""),
                         str(row.get("end_excluding") or ""), str(row.get("component_hint") or ""), str(row.get("node_operator") or "")))
        conn.execute(
            "INSERT INTO vuln_source_fetch (cve_id, source, status, fetched_at, detail) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(cve_id, source) DO UPDATE SET status = excluded.status, fetched_at = excluded.fetched_at, detail = excluded.detail",
            (cve_id, fetch_key, status, now_iso(), str(detail or "")[:300]))


def vuln_source_fetch_state(paths: Dict[str, Path], fetch_key: str) -> Dict[str, Dict[str, str]]:
    with get_connection(paths) as conn:
        return {r["cve_id"]: {"status": r["status"], "fetched_at": r["fetched_at"]}
                for r in conn.execute("SELECT cve_id, status, fetched_at FROM vuln_source_fetch WHERE source = ?", (_clean(fetch_key),)).fetchall()}


def list_vuln_source_ranges(paths: Dict[str, Path], cpe_vendor: str, cpe_product: str) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Ranges from sources other than NVD for one product: {cve_id: {source: [range, ...]}}."""
    cpe_vendor, cpe_product = _clean(cpe_vendor), _clean(cpe_product)
    grouped: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    with get_connection(paths) as conn:
        for r in conn.execute("SELECT * FROM vuln_source_ranges WHERE cpe_vendor = ? AND cpe_product = ? ORDER BY id", (cpe_vendor, cpe_product)).fetchall():
            row = dict(r)
            row.setdefault("cpe_product", cpe_product)
            grouped.setdefault(r["cve_id"], {}).setdefault(r["source"], []).append(row)
    return grouped


def vuln_source_summary(paths: Dict[str, Path]) -> List[Dict[str, Any]]:
    """Per source: how many CVE reads, how many succeeded or failed, and the newest read, for Core Status. A fetch key is
    '<source>|<vendor>|<product>'; the summary groups on the part before the first bar."""
    totals: Dict[str, Dict[str, Any]] = {}
    with get_connection(paths) as conn:
        for r in conn.execute("SELECT source, status, fetched_at FROM vuln_source_fetch").fetchall():
            name = str(r["source"]).split("|", 1)[0]
            t = totals.setdefault(name, {"source": name, "read": 0, "ok": 0, "errors": 0, "newest": ""})
            t["read"] += 1
            t["ok"] += 1 if r["status"] == "ok" else 0
            t["errors"] += 1 if r["status"] == "error" else 0
            t["newest"] = max(t["newest"], str(r["fetched_at"] or ""))
    return [totals[k] for k in sorted(totals)]


def replace_resolution_cases(paths: Dict[str, Path], domain: str, subject: str, scan_run_id: str, cases: List[Dict[str, Any]], target_prefix: str = "") -> Dict[str, int]:
    """Current-state upsert for one subject within one domain: cases reconfirmed
    by this call are kept (an existing case keeps its attempt log and state),
    new ones are opened, and open cases for the subject that were not
    reconfirmed are removed, because the gap they describe no longer exists.
    Cases already resolved or exhausted are left alone. target_prefix scopes the
    stale removal so one phase never clears another's cases for the same subject."""
    domain, subject = _clean(domain), _clean(subject)
    if not domain or not subject:
        return {"opened": 0, "kept": 0, "closed": 0}
    seen_at = now_iso()
    opened = kept = closed = 0
    with get_connection(paths) as conn:
        keep_targets = set()
        for case in cases:
            target = _clean(case.get("target"))
            if not target:
                continue
            keep_targets.add(target)
            row = conn.execute("SELECT id FROM resolution_cases WHERE domain = ? AND subject = ? AND target = ?", (domain, subject, target)).fetchone()
            detail = json.dumps(case.get("detail") or {}, sort_keys=True)
            if row is None:
                conn.execute(
                    "INSERT INTO resolution_cases (domain, subject, target, reason_code, needs, detail_json, state, scan_run_id, first_seen_at, last_seen_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)",
                    (domain, subject, target, _clean(case.get("reason_code")), _clean(case.get("needs")), detail, scan_run_id, seen_at, seen_at),
                )
                opened += 1
            else:
                conn.execute(
                    "UPDATE resolution_cases SET reason_code = ?, needs = ?, detail_json = ?, scan_run_id = ?, last_seen_at = ? WHERE id = ?",
                    (_clean(case.get("reason_code")), _clean(case.get("needs")), detail, scan_run_id, seen_at, row["id"]),
                )
                kept += 1
        like = (target_prefix + "%") if target_prefix else "%"
        for r in conn.execute(
            "SELECT id, target FROM resolution_cases WHERE domain = ? AND subject = ? AND state = 'open' AND target LIKE ?", (domain, subject, like)
        ).fetchall():
            if r["target"] not in keep_targets:
                conn.execute("DELETE FROM resolution_cases WHERE id = ?", (r["id"],))
                closed += 1
    return {"opened": opened, "kept": kept, "closed": closed}


def list_resolution_cases(paths: Dict[str, Path], domain: Optional[str] = None, subject: Optional[str] = None, state: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    clauses, args = [], []
    for column, value in (("domain", domain), ("subject", subject), ("state", state)):
        if value:
            clauses.append(f"{column} = ?")
            args.append(value)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with get_connection(paths) as conn:
        rows = conn.execute(f"SELECT * FROM resolution_cases{where} ORDER BY last_seen_at DESC, id DESC LIMIT ?", args + [max(1, int(limit))]).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            for column, fallback in (("detail_json", {}), ("attempts_json", [])):
                try:
                    item[column[:-5]] = json.loads(item.get(column) or json.dumps(fallback))
                except Exception:
                    item[column[:-5]] = fallback
            out.append(item)
        return out


RESOLUTION_REVIEW_TRANSITIONS = {
    # What an administrator may do to a case. Everything else is the engine's
    # to decide: resolved needs a verified result, resolving belongs to a probe
    # run, and neither is ever set by hand.
    ("open", "dismissed"): "dismiss",
    ("dismissed", "open"): "reopen",
    ("exhausted", "open"): "retry",
}
RESOLUTION_NOTE_MAX = 500
RESOLUTION_ATTEMPT_LOG_MAX = 100


def transition_resolution_case(paths: Dict[str, Path], case_id: int, new_state: str, actor: str, note: str = "") -> Dict[str, Any]:
    """Move one case between the states an administrator may set, and record who
    did it in the case's attempt log. Dismissing needs a reason, because a
    dismissed case stops asking for attention and the reason is the only
    evidence of why. Raises KeyError for an unknown case and ValueError for a
    transition that is not allowed or a note that is missing or too long."""
    new_state = _clean(new_state).lower()
    note = _clean(note)
    if len(note) > RESOLUTION_NOTE_MAX:
        raise ValueError(f"The note is limited to {RESOLUTION_NOTE_MAX} characters.")
    with get_connection(paths) as conn:
        row = conn.execute("SELECT * FROM resolution_cases WHERE id = ?", (int(case_id),)).fetchone()
        if row is None:
            raise KeyError(f"Case {case_id} was not found.")
        action = RESOLUTION_REVIEW_TRANSITIONS.get((row["state"], new_state))
        if action is None:
            raise ValueError(f"A case that is {row['state']} cannot be set to {new_state or 'nothing'} by hand.")
        if action == "dismiss" and not note:
            raise ValueError("Say why this case is being dismissed.")
        try:
            attempts = json.loads(row["attempts_json"] or "[]")
        except Exception:
            attempts = []
        if not isinstance(attempts, list):
            attempts = []
        attempts.append({"at": now_iso(), "by": _clean(actor), "action": action, "from": row["state"], "to": new_state, "note": note})
        attempts = attempts[-RESOLUTION_ATTEMPT_LOG_MAX:]
        conn.execute("UPDATE resolution_cases SET state = ?, attempts_json = ?, resolved_at = NULL WHERE id = ?", (new_state, json.dumps(attempts), int(case_id)))
        return {"id": int(case_id), "domain": row["domain"], "subject": row["subject"], "target": row["target"], "from": row["state"], "to": new_state, "action": action}


RESOLUTION_RULE_TRANSITIONS = {
    ("proposed", "approved"): "approve",
    ("proposed", "rejected"): "reject",
    ("approved", "demoted"): "demote",
}


def _rule_row(row: Any) -> Dict[str, Any]:
    item = dict(row)
    try:
        item["evidence"] = json.loads(item.get("evidence_json") or "{}")
    except Exception:
        item["evidence"] = {}
    item.pop("evidence_json", None)
    return item


def propose_resolution_rule(paths: Dict[str, Path], domain: str, vendor: str, product: str, hint: str, field: str, scheme: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Record a proposal, once. If the same (vendor, product, hint, field) is already
    proposed, approved or was rejected by a person, nothing is added: a rejected proposal is
    not re-asked every scan, and an approved rule is not proposed again. Returns
    {id, created}."""
    keys = [_clean(x) for x in (domain, vendor, product, hint, field)]
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT id FROM resolution_rules WHERE domain = ? AND vendor = ? AND product = ? AND hint = ? AND field = ? AND state IN ('proposed', 'approved', 'rejected') ORDER BY id DESC LIMIT 1",
            keys,
        ).fetchone()
        if row is not None:
            return {"id": int(row["id"]), "created": False}
        cur = conn.execute(
            "INSERT INTO resolution_rules (domain, vendor, product, hint, field, scheme, state, evidence_json, proposed_at) VALUES (?, ?, ?, ?, ?, ?, 'proposed', ?, ?)",
            keys + [_clean(scheme), json.dumps(evidence), now_iso()],
        )
        return {"id": int(cur.lastrowid), "created": True}


def list_resolution_rules(paths: Dict[str, Path], state: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    args: List[Any] = []
    where = ""
    if state:
        where = " WHERE state = ?"
        args.append(_clean(state))
    with get_connection(paths) as conn:
        rows = conn.execute(f"SELECT * FROM resolution_rules{where} ORDER BY id DESC LIMIT ?", args + [max(1, min(int(limit), 1000))]).fetchall()
        return [_rule_row(r) for r in rows]


def decide_resolution_rule(paths: Dict[str, Path], rule_id: int, new_state: str, actor: str, note: str = "") -> Dict[str, Any]:
    """Approve, reject or demote a rule. Rejecting and demoting need a reason. Approving gives
    the rule the next version for its (vendor, product, hint) and demotes nothing: an older
    approved version simply stops being the latest. KeyError for an unknown rule, ValueError
    for a transition that is not allowed or a missing or over-long note."""
    new_state = _clean(new_state).lower()
    note = _clean(note)
    if len(note) > RESOLUTION_NOTE_MAX:
        raise ValueError(f"The note is limited to {RESOLUTION_NOTE_MAX} characters.")
    with get_connection(paths) as conn:
        row = conn.execute("SELECT * FROM resolution_rules WHERE id = ?", (int(rule_id),)).fetchone()
        if row is None:
            raise KeyError(f"Rule {rule_id} was not found.")
        action = RESOLUTION_RULE_TRANSITIONS.get((row["state"], new_state))
        if action is None:
            raise ValueError(f"A rule that is {row['state']} cannot be set to {new_state or 'nothing'}.")
        if action in ("reject", "demote") and not note:
            raise ValueError("Say why.")
        version = row["version"]
        if action == "approve":
            top = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM resolution_rules WHERE domain = ? AND vendor = ? AND product = ? AND hint = ?",
                (row["domain"], row["vendor"], row["product"], row["hint"]),
            ).fetchone()
            version = int(top["v"]) + 1
        conn.execute(
            "UPDATE resolution_rules SET state = ?, version = ?, decided_by = ?, decided_at = ?, note = ? WHERE id = ?",
            (new_state, version, _clean(actor), now_iso(), note, int(rule_id)),
        )
        return {"id": int(rule_id), "from": row["state"], "to": new_state, "action": action, "version": version,
                "vendor": row["vendor"], "product": row["product"], "hint": row["hint"], "field": row["field"]}


def approved_resolution_rules(paths: Dict[str, Path], domain: str = "vulnerability") -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """The rule in force for each (vendor, product, hint): the latest approved version that
    has not been demoted. This is the only thing the scan reads."""
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT * FROM resolution_rules WHERE domain = ? AND state = 'approved' ORDER BY version ASC, id ASC", (_clean(domain),)).fetchall()
    for r in rows:
        out[(r["vendor"], r["product"], r["hint"])] = _rule_row(r)
    return out


BROKER_FEATURE_MAX = 64
BROKER_FEATURE_NAME_MAX = 64


def clean_broker_features(raw: Any) -> Optional[Dict[str, Any]]:
    """The broker's own report ({"BrokerVersion": str, "Features": [str]}) reduced to what may be stored, or None
    when it is not a usable report. Names are lower-case words and dashes only, bounded in number and length, so an
    agent cannot fill the store with arbitrary text."""
    if not isinstance(raw, dict):
        return None
    listed = raw.get("Features")
    if isinstance(listed, str):
        listed = [listed]  # PowerShell 5.1 can flatten a one-item array to a bare string
    if not isinstance(listed, list):
        return None
    names = []
    for item in listed[:BROKER_FEATURE_MAX]:
        name = str(item or "").strip()
        if name and len(name) <= BROKER_FEATURE_NAME_MAX and all(c.islower() and c.isascii() or c.isdigit() or c == "-" for c in name):
            names.append(name)
    version = str(raw.get("BrokerVersion") or "").strip()[:32]
    return {"version": version, "features": sorted(set(names))}


def set_endpoint_broker_features(paths: Dict[str, Path], endpoint_identity: str, version: str, features: List[str]) -> None:
    identity = _clean(endpoint_identity)
    if not identity:
        return
    with get_connection(paths) as conn:
        conn.execute(
            "INSERT INTO endpoint_broker_features (endpoint_identity, broker_version, features_json, reported_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(endpoint_identity) DO UPDATE SET broker_version = excluded.broker_version, features_json = excluded.features_json, reported_at = excluded.reported_at",
            (identity, _clean(version)[:32], json.dumps(sorted(set(features))), now_iso()))


def get_endpoint_broker_features(paths: Dict[str, Path], endpoint_identity: str) -> Optional[Dict[str, Any]]:
    with get_connection(paths) as conn:
        row = conn.execute("SELECT broker_version, features_json, reported_at FROM endpoint_broker_features WHERE endpoint_identity = ?", (_clean(endpoint_identity),)).fetchone()
        if row is None:
            return None
        try:
            features = json.loads(row["features_json"] or "[]")
        except Exception:
            features = []
        return {"version": row["broker_version"], "features": features if isinstance(features, list) else [], "reported_at": row["reported_at"]}


BROKER_LIST_MAX = 5000


def list_endpoint_broker_features(paths: Dict[str, Path], limit: int = BROKER_LIST_MAX) -> List[Dict[str, Any]]:
    """Every endpoint's last broker report, newest report first. Bounded, so a large fleet cannot make one request unbounded."""
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT endpoint_identity, broker_version, features_json, reported_at FROM endpoint_broker_features ORDER BY reported_at DESC, endpoint_identity ASC LIMIT ?",
            (max(1, min(int(limit), BROKER_LIST_MAX)),),
        ).fetchall()
    out: List[Dict[str, Any]] = []
    for row in rows:
        try:
            features = json.loads(row["features_json"] or "[]")
        except Exception:
            features = []
        out.append({"Endpoint": row["endpoint_identity"], "Version": row["broker_version"],
                    "Features": features if isinstance(features, list) else [], "ReportedAt": row["reported_at"]})
    return out


RESOLUTION_RULE_CHECK_KEEP = 20


def record_resolution_rule_check(paths: Dict[str, Path], rule_id: int, passed: bool, summary: str) -> List[bool]:
    """Append one re-test result and return the rule's recent results, oldest first (bounded)."""
    with get_connection(paths) as conn:
        conn.execute("INSERT INTO resolution_rule_checks (rule_id, checked_at, passed, summary) VALUES (?, ?, ?, ?)",
                     (int(rule_id), now_iso(), 1 if passed else 0, _clean(summary)[:RESOLUTION_NOTE_MAX]))
        conn.execute("DELETE FROM resolution_rule_checks WHERE rule_id = ? AND id NOT IN "
                     "(SELECT id FROM resolution_rule_checks WHERE rule_id = ? ORDER BY id DESC LIMIT ?)",
                     (int(rule_id), int(rule_id), RESOLUTION_RULE_CHECK_KEEP))
        rows = conn.execute("SELECT passed FROM resolution_rule_checks WHERE rule_id = ? ORDER BY id ASC", (int(rule_id),)).fetchall()
        return [bool(r["passed"]) for r in rows]


def list_resolution_rule_checks(paths: Dict[str, Path], rule_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT checked_at, passed, summary FROM resolution_rule_checks WHERE rule_id = ? ORDER BY id DESC LIMIT ?",
                            (int(rule_id), max(1, min(int(limit), RESOLUTION_RULE_CHECK_KEEP)))).fetchall()
        return [{"checked_at": r["checked_at"], "passed": bool(r["passed"]), "summary": r["summary"]} for r in rows]


def append_resolution_attempts(paths: Dict[str, Path], case_id: int, entries: List[Dict[str, Any]]) -> None:
    """Add probe/hypothesis results to a case's attempt log (every one, including the ones
    that found nothing). Bounded like every other write to the log."""
    with get_connection(paths) as conn:
        row = conn.execute("SELECT attempts_json FROM resolution_cases WHERE id = ?", (int(case_id),)).fetchone()
        if row is None:
            return
        try:
            attempts = json.loads(row["attempts_json"] or "[]")
        except Exception:
            attempts = []
        if not isinstance(attempts, list):
            attempts = []
        stamp = now_iso()
        for entry in entries:
            attempts.append({"at": stamp, **entry})
        conn.execute("UPDATE resolution_cases SET attempts_json = ? WHERE id = ?", (json.dumps(attempts[-RESOLUTION_ATTEMPT_LOG_MAX:]), int(case_id)))


def resolution_review_view(paths: Dict[str, Path], domain: Optional[str] = None, state: Optional[str] = None, limit: int = 200) -> Dict[str, Any]:
    """The Needs-review view: cases with their attempt log, plus the counts by
    state. The counts are of cases only. A conformance or findings figure never
    reads from here, so an open case cannot make an endpoint look compliant or
    vulnerable."""
    limit = max(1, min(int(limit), 1000))
    cases = list_resolution_cases(paths, domain=domain or None, state=state or None, limit=limit)
    return {"cases": cases, "counts": resolution_case_counts(paths, domain or None), "limit": limit, "truncated": len(cases) >= limit}


def resolution_case_counts(paths: Dict[str, Path], domain: Optional[str] = None) -> Dict[str, int]:
    args: List[Any] = []
    where = ""
    if domain:
        where = " WHERE domain = ?"
        args.append(domain)
    with get_connection(paths) as conn:
        rows = conn.execute(f"SELECT state, COUNT(*) AS n FROM resolution_cases{where} GROUP BY state", args).fetchall()
        return {r["state"]: int(r["n"]) for r in rows}


def resolution_case_summary(paths: Dict[str, Path], domain: str, limit: int = 20000) -> Dict[str, Any]:
    """Open cases for a domain, rolled up by reason and by product, so a large
    number reads as "696 of one product, by reason" instead of one figure. A case
    carries its product in detail.package/detail.vendor; one without is counted
    under reasons only."""
    by_reason: Dict[str, int] = {}
    by_product: Dict[Tuple[str, str], Dict[str, Any]] = {}
    total = 0
    with get_connection(paths) as conn:
        rows = conn.execute(
            "SELECT reason_code, detail_json FROM resolution_cases WHERE domain = ? AND state = 'open' LIMIT ?",
            (_clean(domain), max(1, int(limit))),
        ).fetchall()
    for r in rows:
        total += 1
        reason = r["reason_code"] or "unspecified"
        by_reason[reason] = by_reason.get(reason, 0) + 1
        try:
            detail = json.loads(r["detail_json"] or "{}")
        except Exception:
            detail = {}
        vendor, product = _clean(detail.get("vendor")), _clean(detail.get("package"))
        if not product:
            continue
        entry = by_product.setdefault((vendor, product), {"vendor": vendor, "product": product, "total": 0, "reasons": {}})
        entry["total"] += 1
        entry["reasons"][reason] = entry["reasons"].get(reason, 0) + 1
    products = sorted(by_product.values(), key=lambda e: (-e["total"], e["vendor"], e["product"]))
    return {"total": total, "byReason": by_reason, "byProduct": products}


def software_coverage(paths: Dict[str, Path]) -> Dict[str, int]:
    """How much of the estate's software the engine can speak about. A product
    is assessed only when it is identified AND its range cache has synced at
    least once; everything else is reported as not assessed rather than clean.

    Components that are not applications with their own vulnerability feed (SDK pieces, drivers) are counted apart as
    out_of_scope and are not part of products, so a fully assessed estate reads as complete. identified counts both an
    administrator's mappings and the engine's own; pending_identity is what is still being retried; unmapped is what
    was looked for and not found; unversioned is software whose version could not be learned."""
    with get_connection(paths) as conn:
        def one(sql: str) -> int:
            return int(conn.execute(sql).fetchone()["n"])
        present = "endpoint_count > 0"
        assessable = f"{present} AND identity_status != 'excluded'"
        return {
            "products": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable}"),
            "identified": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status IN ('curated', 'auto')"),
            "identified_auto": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status = 'auto'"),
            "identified_curated": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status = 'curated'"),
            "auto_identified": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status = 'auto'"),
            "pending_identity": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status = 'candidate'"),
            "unmapped": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status IN ('unmapped', 'no-match')"),
            "unversioned": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {assessable} AND identity_status = 'no-version'"),
            "out_of_scope": one(f"SELECT COUNT(*) AS n FROM software_products WHERE {present} AND identity_status = 'excluded'"),
            "assessed": one(
                "SELECT COUNT(*) AS n FROM software_products p JOIN vuln_kb_products k "
                "ON k.cpe_vendor = p.cpe_vendor AND k.cpe_product = p.cpe_product "
                "WHERE p.endpoint_count > 0 AND p.identity_status IN ('curated', 'auto') AND k.last_synced_at IS NOT NULL"
            ),
        }


def _normalize_app_name(name: str) -> str:
    return " ".join(str(name or "").strip().lower().split())


def insert_discovered_app_candidate_if_new(
    paths: Dict[str, Path], installed_name: str, occurrence_count: int = 1,
    suggested_cpe_vendor: str = "", suggested_cpe_product: str = "", suggested_cpe_name: str = "",
    nvd_title: str = "", match_confidence: Optional[float] = None, status: str = "pending",
) -> None:
    """Insert one discovered-name candidate, or bump its fleet_occurrence_count
    if this normalized name was already seen (same ON CONFLICT DO UPDATE
    idiom as _upsert_known_package_row -- atomic, so two concurrent discovery
    runs can never collide). Never touches status/suggestion columns on an
    existing row: those are only ever set once at first discovery or by an
    explicit admin approve/reject, not silently overwritten on a repeat
    sighting."""
    normalized = _normalize_app_name(installed_name)
    if not normalized:
        return
    with get_connection(paths) as conn:
        conn.execute(
            """
            INSERT INTO discovered_app_candidates
                (installed_name, installed_name_normalized, fleet_occurrence_count,
                 suggested_cpe_vendor, suggested_cpe_product, suggested_cpe_name,
                 nvd_title, match_confidence, status, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(installed_name_normalized) DO UPDATE SET
                fleet_occurrence_count = discovered_app_candidates.fleet_occurrence_count + excluded.fleet_occurrence_count
            """,
            (
                str(installed_name or "").strip()[:200], normalized, max(1, int(occurrence_count)),
                str(suggested_cpe_vendor or "").strip().lower()[:128] or None,
                str(suggested_cpe_product or "").strip().lower()[:128] or None,
                str(suggested_cpe_name or "").strip()[:300] or None,
                str(nvd_title or "").strip()[:300] or None,
                float(match_confidence) if match_confidence is not None else None,
                status, now_iso(),
            ),
        )


def discovered_app_candidate_statuses(paths: Dict[str, Path]) -> Dict[str, str]:
    """Normalized name -> status for every discovered candidate, in one read."""
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT installed_name_normalized, status FROM discovered_app_candidates").fetchall()
        return {row["installed_name_normalized"]: row["status"] for row in rows}


def discovered_app_candidate_known_names(paths: Dict[str, Path]) -> set:
    """Every normalized name already seen by a past discovery run (any
    status) -- lets discover_third_party_app_candidates() skip re-querying
    NVD for a name it already has a verdict or a pending row for."""
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT installed_name_normalized FROM discovered_app_candidates").fetchall()
        return {row["installed_name_normalized"] for row in rows}


def get_discovered_app_candidate_by_normalized_name(paths: Dict[str, Path], installed_name: str) -> Optional[Dict[str, Any]]:
    """Look up a just-inserted (or older) candidate row by its normalized
    name -- insert_discovered_app_candidate_if_new() doesn't return an id,
    and cursor.lastrowid is unreliable on its ON CONFLICT DO UPDATE path, so
    an auto-approve caller that needs the row's id does a fresh lookup here
    instead."""
    normalized = _normalize_app_name(installed_name)
    if not normalized:
        return None
    with get_connection(paths) as conn:
        row = conn.execute(
            "SELECT id, status FROM discovered_app_candidates WHERE installed_name_normalized = ?",
            (normalized,),
        ).fetchone()
        return dict(row) if row else None


def list_discovered_app_candidates(paths: Dict[str, Path], status: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    where, params = "", []
    if status:
        where = "WHERE status = ?"
        params.append(str(status))
    params.append(max(1, min(2000, int(limit))))
    with get_connection(paths) as conn:
        rows = conn.execute(
            f"SELECT id, installed_name, fleet_occurrence_count, suggested_cpe_vendor, suggested_cpe_product, "
            f"suggested_cpe_name, nvd_title, match_confidence, status, discovered_at, reviewed_at, reviewed_by "
            f"FROM discovered_app_candidates {where} ORDER BY fleet_occurrence_count DESC, discovered_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def discovered_app_candidate_stats(paths: Dict[str, Path]) -> Dict[str, int]:
    with get_connection(paths) as conn:
        rows = conn.execute("SELECT status, COUNT(*) AS n FROM discovered_app_candidates GROUP BY status").fetchall()
        return {row["status"]: row["n"] for row in rows}


def _get_discovered_app_candidate(conn: sqlite3.Connection, candidate_id: int) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM discovered_app_candidates WHERE id = ?", (int(candidate_id),)).fetchone()
    return dict(row) if row else None


def get_discovered_app_candidate(paths: Dict[str, Path], candidate_id: int) -> Optional[Dict[str, Any]]:
    with get_connection(paths) as conn:
        return _get_discovered_app_candidate(conn, candidate_id)


def mark_discovered_app_candidate_approved(paths: Dict[str, Path], candidate_id: int, reviewed_by: str) -> Optional[Dict[str, Any]]:
    """Marks the row approved and returns its pre-update fields (suggested
    vendor/product/name) so the caller can copy them into the real curated
    apps list in config.json -- this function only ever touches the
    datastore row, never config, keeping the "write config" side effect
    entirely in the caller (mirrors approve_discovered_app_candidate)."""
    with get_connection(paths) as conn:
        row = _get_discovered_app_candidate(conn, candidate_id)
        if not row:
            return None
        conn.execute(
            "UPDATE discovered_app_candidates SET status = 'approved', reviewed_at = ?, reviewed_by = ? WHERE id = ?",
            (now_iso(), str(reviewed_by or ""), int(candidate_id)),
        )
        return row


def mark_discovered_app_candidate_rejected(paths: Dict[str, Path], candidate_id: int, reviewed_by: str) -> bool:
    with get_connection(paths) as conn:
        row = _get_discovered_app_candidate(conn, candidate_id)
        if not row:
            return False
        conn.execute(
            "UPDATE discovered_app_candidates SET status = 'rejected', reviewed_at = ?, reviewed_by = ? WHERE id = ?",
            (now_iso(), str(reviewed_by or ""), int(candidate_id)),
        )
        return True


METRIC_COLUMNS = ("cpu_percent", "memory_percent", "disk_percent", "net_rx_bytes_per_s", "net_tx_bytes_per_s",
                  "conformance_percent", "open_vulnerabilities", "endpoints_reporting", "endpoints_total")


def count_vulnerability_findings(paths: Dict[str, Path]) -> int:
    with get_connection(paths) as conn:
        return int(conn.execute("SELECT COUNT(*) AS n FROM vulnerability_findings").fetchone()["n"])


def record_metric_sample(paths: Dict[str, Path], ts: int, values: Dict[str, Any]) -> bool:
    """Stores one sample. The first sample for a given second wins. Unknown keys are ignored and a missing or non-numeric
    figure is stored as NULL."""
    row = []
    for col in METRIC_COLUMNS:
        v = values.get(col)
        row.append(float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None)
    with get_connection(paths) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO metric_samples (ts, " + ", ".join(METRIC_COLUMNS) + ") VALUES (?" + ", ?" * len(METRIC_COLUMNS) + ")",
            [int(ts)] + row)
        conn.commit()
        return (cur.rowcount or 0) == 1


def rollup_metric_samples(paths: Dict[str, Path], now_ts: int) -> int:
    """Averages every completed hour of raw samples that has no hourly row yet into metric_samples_hourly. The current hour is
    left alone so it is never rolled up part-way. Returns the number of hours written."""
    current_hour = (int(now_ts) // 3600) * 3600
    avgs = ", ".join("AVG(%s)" % c for c in METRIC_COLUMNS)
    with get_connection(paths) as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO metric_samples_hourly (ts, samples, " + ", ".join(METRIC_COLUMNS) + ") "
            "SELECT (ts / 3600) * 3600 AS h, COUNT(*), " + avgs + " FROM metric_samples WHERE ts < ? GROUP BY h",
            (current_hour,))
        conn.commit()
        return cur.rowcount or 0


def prune_metric_samples(paths: Dict[str, Path], now_ts: int, retention_days: int, raw_keep_hours: int = 48) -> Dict[str, int]:
    """Drops raw samples older than raw_keep_hours (only ones already rolled up) and hourly rows older than retention_days.
    retention_days <= 0 keeps the hourly rows indefinitely. Raw samples are never kept longer than the retention."""
    raw_seconds = int(raw_keep_hours) * 3600
    if retention_days and int(retention_days) > 0:
        raw_seconds = min(raw_seconds, int(retention_days) * 86400)
    raw_cut = int(now_ts) - raw_seconds
    with get_connection(paths) as conn:
        raw = conn.execute(
            "DELETE FROM metric_samples WHERE ts < ? AND ((ts / 3600) * 3600) IN (SELECT ts FROM metric_samples_hourly)",
            (raw_cut,)).rowcount or 0
        hourly = 0
        if retention_days and int(retention_days) > 0:
            hourly = conn.execute("DELETE FROM metric_samples_hourly WHERE ts < ?", (int(now_ts) - int(retention_days) * 86400,)).rowcount or 0
        conn.commit()
    return {"raw": raw, "hourly": hourly}


def query_metric_samples(paths: Dict[str, Path], start_ts: int) -> Dict[str, Any]:
    """Raw rows and hourly rows from start_ts on (oldest first, as dicts) plus the earliest timestamp held in either table."""
    cols = ", ".join(METRIC_COLUMNS)
    with get_connection(paths) as conn:
        raw = [dict(r) for r in conn.execute("SELECT ts, " + cols + " FROM metric_samples WHERE ts >= ? ORDER BY ts", (int(start_ts),)).fetchall()]
        hourly = [dict(r) for r in conn.execute("SELECT ts, " + cols + " FROM metric_samples_hourly WHERE ts + 3600 > ? ORDER BY ts", (int(start_ts),)).fetchall()]
        e1 = conn.execute("SELECT MIN(ts) AS t FROM metric_samples").fetchone()["t"]
        e2 = conn.execute("SELECT MIN(ts) AS t FROM metric_samples_hourly").fetchone()["t"]
    earliest = min(t for t in (e1, e2) if t is not None) if (e1 is not None or e2 is not None) else None
    return {"raw": raw, "hourly": hourly, "earliest": earliest}
