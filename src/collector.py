#!/usr/bin/env python3
"""Argent Sentinel host collector.

Imports immutable WordPress, OpenSSH, and mail event batches, deduplicates
events, correlates credential-spray, SSH brute-force, account-keyed mail
slow-burn, and Access Guard registration-abuse incidents, imports Nginx
abuse-context observations, correlates network tuples, and optionally submits
CrowdSec decisions and sanitized abuse reports.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import datetime as dt
import email.utils
import errno
import fcntl
import glob
import hashlib
import hmac
import http.client
import importlib.util
import ipaddress
import json
import logging
import os
import re
import sys
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

try:
    import ban_sync
except ModuleNotFoundError:
    _BAN_SYNC_PATH = Path(__file__).with_name("ban_sync.py")
    _BAN_SYNC_SPEC = importlib.util.spec_from_file_location("ban_sync", _BAN_SYNC_PATH)
    if _BAN_SYNC_SPEC is None or _BAN_SYNC_SPEC.loader is None:
        raise
    ban_sync = importlib.util.module_from_spec(_BAN_SYNC_SPEC)
    sys.modules.setdefault("ban_sync", ban_sync)
    _BAN_SYNC_SPEC.loader.exec_module(ban_sync)

try:
    import timer_policy
except ModuleNotFoundError:
    _TIMER_POLICY_SPEC = importlib.util.spec_from_file_location(
        "timer_policy", Path(__file__).with_name("timer_policy.py")
    )
    if _TIMER_POLICY_SPEC is None or _TIMER_POLICY_SPEC.loader is None:
        raise
    timer_policy = importlib.util.module_from_spec(_TIMER_POLICY_SPEC)
    _TIMER_POLICY_SPEC.loader.exec_module(timer_policy)

LOG = logging.getLogger("argent-sentinel")
UTC = dt.timezone.utc
APP_VERSION = "0.5.8.5"
SCHEMA_VERSION = 9

DEFAULTS: dict[str, Any] = {
    "state_db": "/var/lib/argent-sentinel/collector/state.sqlite3",
    "node": {
        "id": "nidhoggur",
        "fqdn": "nidhoggur.argentwolf.org",
        "central_url": "https://sentinel.argentwolf.org/",
    },
    "lock_file": "/run/argent-sentinel/collector.lock",
    # Seconds a lock-taking command (migrate, run, protection-state-refresh,
    # ban-sync-merge, report-batch) waits for the shared collector lock before
    # giving up. Readers such as the dashboard snapshot hold a shared lock for
    # several seconds every minute; failing immediately made the collector's
    # ExecStartPre migrate exit 1 whenever the two timers overlapped. 0 restores
    # the historical fail-fast behaviour.
    "lock_wait_seconds": 45,
    # Bounded retry with exponential backoff layered on lock_wait_seconds for
    # the long-running lock takers (migrate, protection-state-refresh and
    # report-batch). A dashboard snapshot can hold the lock longer than one
    # wait (about 52 s observed on nidhoggur), so each of these commands makes
    # up to lock_retry_attempts further waits, sleeping
    # lock_retry_backoff_seconds, then twice that, and so on (capped at 120 s)
    # between waits. Ignored when lock_wait_seconds is 0 (fail fast).
    "lock_retry_attempts": 2,
    "lock_retry_backoff_seconds": 15,
    "incoming_globs": [
        "/var/lib/argent-sentinel/drop/wordpress/*/incoming/*.json",
        "/var/lib/argent-sentinel/drop/remote/*/events/incoming/*.json",
    ],
    "processing_dir": "/var/lib/argent-sentinel/collector/processing",
    "archive_dir": "/var/lib/argent-sentinel/collector/archive",
    "rejected_dir": "/var/lib/argent-sentinel/collector/rejected",
    "max_batch_bytes": 20 * 1024 * 1024,
    "abuse_context": {
        "enabled": False,
        "incoming_globs": [
            "/var/lib/argent-sentinel/drop/nginx/*/incoming/*.jsonl",
            "/var/lib/argent-sentinel/drop/nginx/*/incoming/*.json",
            "/var/lib/argent-sentinel/drop/remote/*/abuse-context/incoming/*.jsonl",
            "/var/lib/argent-sentinel/drop/remote/*/abuse-context/incoming/*.json",
        ],
        "processing_dir": "/var/lib/argent-sentinel/collector/abuse-context-processing",
        "archive_dir": "/var/lib/argent-sentinel/collector/abuse-context-archive",
        "rejected_dir": "/var/lib/argent-sentinel/collector/abuse-context-rejected",
        "max_file_bytes": 20 * 1024 * 1024,
        "max_line_bytes": 64 * 1024,
        "fallback_correlation_seconds": 2,
    },
    "protection_inventory": {
        "incoming_globs": [
            "/var/lib/argent-sentinel/drop/remote/*/protection/incoming/*.json"
        ],
        "processing_dir": "/var/lib/argent-sentinel/collector/protection-processing",
        "archive_dir": "/var/lib/argent-sentinel/collector/protection-archive",
        "rejected_dir": "/var/lib/argent-sentinel/collector/protection-rejected",
        "max_file_bytes": 1024 * 1024,
        "active_max_age_seconds": 86400,
        "stale_grace_seconds": 604800,
        "state_file": "/var/lib/argent-sentinel/collector/effective-protected-cidrs.json",
    },
    "network_reporting": {
        "enabled": True,
        "include_context_min_hostile_ips": 2,
        "max_tuple_evidence": 20,
        "automatic_cidr_blocking": False,
        "automatic_network_email": False,
    },
    "sshd_policy": {
        "enabled": True,
        "window_seconds": 3600,
        "failure_threshold": 1,
        "distinct_accounts": 1,
        "single_account_threshold": 1,
        "incident_merge_seconds": 86400,
    },
    "web_policy": {
        "enabled": True,
        "window_seconds": 600,
        "suspicious_threshold": 3,
        "distinct_targets": 1,
        "high_volume_threshold": 100,
        "high_volume_distinct_targets": 25,
        "incident_merge_seconds": 86400,
        "immediate_statuses": [444],
        "review_statuses": [429],
        "policy_denied_user_agents": ["meta-externalagent"],
    },
    "persistent_wordpress_policy": {
        "enabled": True,
        "window_seconds": 86400,
        "failure_threshold": 6,
        "distinct_accounts": 2,
        "single_account_threshold": 12,
        "incident_merge_seconds": 86400,
        "abuse_reporting_enabled": False,
    },
    # Account-keyed slow-burn policy for service "mail" / "mail_auth_failed".
    # Unlike WordPress (site + source IP), the key is the HMAC target-account
    # token, aggregated across many source IPs. Enforcement is per source IP
    # only; prefix/ASN aggregation is review-only. Disabled by default. Even
    # when enabled, CrowdSec stays dry-run (incident monitor only) until
    # ``crowdsec_enforcement`` is true *and* the global ``crowdsec.enabled``
    # guard is on, matching ``registration_abuse_policy``.
    "mail_account_policy": {
        "enabled": False,
        "crowdsec_enforcement": False,
        "window_seconds": 86400,
        "failure_threshold": 10,
        "distinct_source_ips": 5,
        "min_failures_per_ip": 2,
        "protected_failure_threshold": 6,
        "protected_distinct_source_ips": 3,
        "incident_merge_seconds": 86400,
        "ban_duration": "168h",
        "abuse_reporting_enabled": False,
        "campaign_review_distinct_ips": 3,
        "campaign_prefix_min_ips": 2,
        "max_campaign_sample_ips": 10,
        "protected_account_tokens": [],
        "protected_accounts_file": "",
        "privacy_key_file": "/etc/argent-sentinel/agent-privacy.key",
        # 0.5.7.0 account-probe rule: keyed by *source IP*, counting distinct
        # accounts the agent classified as nonexistent (account_exists false).
        # Events with existence unknown keep the account-keyed slow-burn
        # behaviour above. CrowdSec for probes has its own operator gate.
        "probe_enabled": True,
        "probe_crowdsec_enforcement": False,
        "probe_window_seconds": 86400,
        "probe_distinct_accounts": 5,
        "probe_failure_threshold": 5,
        "probe_review_distinct_accounts": 3,
        "probe_ban_duration": "72h",
        "probe_abuse_reporting_enabled": False,
    },
    # ArgentWolf Access Guard ``registration_abuse`` evidence carried in ordinary
    # WordPress batches. Site agnostic: any site under drop/wordpress/<site>/
    # may produce it. Disabled by default. Even when enabled, CrowdSec stays
    # dry-run until ``crowdsec_enforcement`` is true *and* the global
    # ``crowdsec.enabled`` guard is on. Decisions are per source IP only;
    # fingerprint/prefix/ASN grouping is review-only.
    "registration_abuse_policy": {
        "enabled": False,
        "crowdsec_enforcement": False,
        "window_seconds": 86400,
        "min_score": 6.0,
        "accepted_confidences": ["high", "medium"],
        "event_threshold": 3,
        "cross_site_distinct_sites": 2,
        "high_confidence_score": 9.0,
        "high_confidence_event_threshold": 2,
        "incident_merge_seconds": 86400,
        "ban_duration": "168h",
        "abuse_reporting_enabled": False,
        "campaign_review_distinct_ips": 3,
        "campaign_prefix_min_ips": 2,
        "max_campaign_sample_ips": 10,
    },
    # Site identity for WordPress batches comes from batch ``source.site_id``.
    # When a batch arrives under drop/wordpress/<dir>/incoming and <dir> differs
    # from that site_id, "warn" logs and imports; "reject" rejects the batch.
    "wordpress_drop": {
        "site_mismatch": "warn",
    },
    "legacy_reporting": {
        "marker_state_dir": "/var/lib/nginx-abuse-drafts",
        "suppress_matching_markers": True,
    },
    "trusted_cidrs": ["127.0.0.0/8", "::1/128", "192.168.0.0/16"],
    "enforcement_protection": {
        "protected_cidrs": [],
    },
    # Cross-node ban sync central merge (0.5.8.0); disabled by default.
    "ban_sync": json.loads(json.dumps(ban_sync.CENTRAL_DEFAULTS)),
    "policy": {
        "window_seconds": 900,
        "failure_threshold": 5,
        "distinct_accounts": 2,
        "single_account_threshold": 10,
        "incident_merge_seconds": 86400,
        "max_enforcement_age_days": 7,
        "ban_duration": "720h",
        "reason_prefix": "argent-sentinel",
        "network_review_window_days": 7,
        "network_review_distinct_ips": 3,
        "network_escalation_distinct_ips": 5,
        "network_escalation_active_days": 3,
        "network_long_block_distinct_ips": 16,
        "network_long_block_incidents": 20,
        "network_long_block_active_days": 1,
        "network_long_block_days": 180,
        "network_severe_block_distinct_ips": 48,
        "network_severe_block_incidents": 48,
        "network_severe_block_days": 365,
        "network_block_min_ipv4_prefix_length": 24,
        "network_block_min_ipv6_prefix_length": 48,
    },
    "crowdsec": {
        "enabled": False,
        "cscli_path": "/usr/bin/cscli",
        "command_timeout_seconds": 20,
    },
    "enrichment": {
        "enabled": True,
        "rdap_url": "https://rdap.org/ip/{ip}",
        "ripe_prefix_url": "https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}",
        "timeout_seconds": 12,
        "cache_days": 7,
        "enrich_when_actions_disabled": False,
        "user_agent": f"Argent-Sentinel/{APP_VERSION} (+self-hosted security abuse reporting)",
        "asn_classifications": {},
    },
    "report_batching": {
        "enabled": False,
        "state_file": "/var/lib/argent-sentinel/collector/report-batch-state.json",
        "grouping": {
            "minimum_ipv4_prefix_length": 24,
            "minimum_ipv6_prefix_length": 48,
        },
        "grace_minutes": 5,
        "max_candidate_incidents": 1000,
        "max_incidents_per_message": 50,
        "max_messages_per_run": 10,
        "ban_only": {
            "asns": [32934],
            "cidrs": ["2a03:2880::/32"],
            "user_agent_tokens": ["meta-externalagent"],
            "allow_user_agent_only": False,
        },
    },
    "abuse_reporting": {
        "enabled": False,
        "test_mode": False,
        "from": "",
        "admin_copy": "",
        "recipient_override": "",
        "sendmail_path": "/usr/sbin/sendmail",
        "send_timeout_seconds": 30,
        "subject_prefix": "[Argent Sentinel]",
        "message_id_domain": "argentwolf.org",
        "operator_contact": "",
        "max_evidence_uuids": 20,
        "max_reports_per_run": 3,
        "max_report_age_hours": 24,
        "recipient_cooldown_minutes": 15,
        "max_reports_per_recipient_per_day": 10,
        "report_not_before_utc": "",
        "retry_backoff_minutes": 60,
        "attach_xarf": True,
        "xarf_version": "4.2.0",
        "xarf_max_evidence_lines": 20,
        "resolve_target_dns": True,
        "resolve_source_rdns": True,
        "public_target_ips": [],
        "reporter_org": "",
        "reporter_org_domain": "",
        "reporter_contact_name": "",
    },
}


WEB_PROBE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("generic-root-php-backdoor", re.compile(
        r"^/(?:3PJcpMFsD8B|admin|adminfuns|ahax|bless|bolt|buy|classwithtostring|css|database|edit|file|filemanager|files|fm|goods|info|item|log|m|mah|mini|radio|root|simple|system|system_log|t|user|worksec|wp|wp-admin|wp-content|wp-file|wp-wlx|x|666|1|222|404|about|ab)\.php(?:\?|$)",
        re.IGNORECASE,
    )),
    ("wp-special-sensitive-php", re.compile(
        r"^/(?:wp-config-sample\.php|wp-content/plugins/hello\.php|wp-admin/includes/admin\.php)(?:\?|$)", re.IGNORECASE,
    )),
    ("wp-content-php-probe", re.compile(
        r"^/wp-content/(?:uploads|plugins|themes)/[^?\s]*\.php(?:\?|$)", re.IGNORECASE,
    )),
    ("wp-includes-php-probe", re.compile(r"^/wp-includes/[^?\s]*\.php(?:\?|$)", re.IGNORECASE)),
    ("wp-json-command-probe", re.compile(
        r"^/wp-json/wp/v2/posts[^?\s]*(?:\?.*)?(?:cmd=|exec=|system=|shell=|passthru=)", re.IGNORECASE,
    )),
    ("sensitive-file-probe", re.compile(
        r"(?:^|/)(?:\.env|\.git/config|\.git/HEAD|wp-config\.php|wp-config\.php\.bak|phpinfo\.php|server-status)(?:\?|$|/)", re.IGNORECASE,
    )),
    ("path-traversal-probe", re.compile(
        r"(?:\.\./|%2e%2e|%252e%252e|/etc/passwd|/proc/self/environ)", re.IGNORECASE,
    )),
    ("cgi-shell-probe", re.compile(
        r"^/cgi-bin/.*(?:/bin/sh|/bin/bash|cmd=|login\.cgi|upload\.php)", re.IGNORECASE,
    )),
)
SEARCH_BOT_UA_RE = re.compile(
    r"(?:Googlebot|bingbot|DuckDuckBot|Applebot|Slurp|YandexBot|Baiduspider)", re.IGNORECASE
)
NEXTCLOUD_CLIENT_UA_RE = re.compile(r"(?:Nextcloud|NextcloudTalk|mirall)", re.IGNORECASE)
NEXTCLOUD_DAV_METHODS = {"PUT", "MKCOL", "PROPFIND", "PROPPATCH", "MOVE", "COPY", "DELETE", "LOCK", "UNLOCK"}


def web_probe_category(path: str) -> str | None:
    for name, pattern in WEB_PROBE_PATTERNS:
        if pattern.search(path):
            return name
    return None


def is_authenticated_nextcloud_dav(raw: Mapping[str, Any], path: str, method: str, user_agent: str) -> bool:
    remote_user = str(first_value(raw, "remote_user", "authenticated_user") or "").strip()
    return bool(
        remote_user and remote_user != "-"
        and path.startswith("/remote.php/dav/files/")
        and method.upper() in NEXTCLOUD_DAV_METHODS
        and NEXTCLOUD_CLIENT_UA_RE.search(user_agent)
    )


class CollectorError(RuntimeError):
    """Expected collector failure."""


def utc_now() -> dt.datetime:
    return dt.datetime.now(UTC)


def utc_text(value: dt.datetime | None = None) -> str:
    value = value or utc_now()
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_time(value: Any) -> dt.datetime:
    if not isinstance(value, str) or not value.strip():
        raise CollectorError("Missing RFC3339 timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise CollectorError(f"Invalid RFC3339 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        raise CollectorError("Timestamp must include a timezone")
    return parsed.astimezone(UTC)


def normalize_protection_inventory(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or value.get("schema_version") != 1:
        raise CollectorError("Unsupported protection inventory schema")
    normalized = dict(value)
    try:
        normalized["inventory_uuid"] = str(
            uuid.UUID(str(value.get("inventory_uuid") or ""))
        )
    except ValueError as exc:
        raise CollectorError("Invalid protection inventory UUID") from exc
    node_id = str(value.get("node_id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", node_id):
        raise CollectorError("Invalid protection inventory node_id")
    normalized["node_id"] = node_id
    generated = parse_time(value.get("generated_at"))
    if generated > utc_now() + dt.timedelta(minutes=10):
        raise CollectorError("Protection inventory is dated too far in the future")
    normalized["generated_at"] = utc_text(generated)
    modes = {"host", "lan-prefix", "manual", "off"}
    configured_mode = str(value.get("configured_mode") or "")
    effective_mode = str(value.get("effective_mode") or "")
    if configured_mode not in modes or effective_mode not in modes:
        raise CollectorError("Invalid protection inventory mode")
    if not isinstance(value.get("operator_confirmed"), bool):
        raise CollectorError("Protection inventory operator_confirmed must be boolean")
    if not isinstance(value.get("enabled"), bool):
        raise CollectorError("Protection inventory enabled must be boolean")
    effective = value.get("effective_cidrs", [])
    if not isinstance(effective, list) or len(effective) > 256:
        raise CollectorError("Protection inventory effective_cidrs must be a bounded list")
    normalized_cidrs: list[str] = []
    for item in effective:
        try:
            cidr = str(ipaddress.ip_network(str(item), strict=False))
        except ValueError as exc:
            raise CollectorError(f"Invalid protection inventory CIDR {item!r}") from exc
        network = ipaddress.ip_network(cidr, strict=False)
        minimum = 24 if network.version == 4 else 48
        if network.prefixlen < minimum:
            raise CollectorError(
                f"Dynamic protected CIDR {network} is broader than /{minimum}"
            )
        if cidr not in normalized_cidrs:
            normalized_cidrs.append(cidr)
    if effective_mode == "host" and any(
        ipaddress.ip_network(item).version == 6
        and ipaddress.ip_network(item).prefixlen != 128
        for item in normalized_cidrs
    ):
        raise CollectorError("Host-mode IPv6 protection must use /128 CIDRs")
    normalized["effective_cidrs"] = normalized_cidrs
    addresses = value.get("addresses", [])
    if not isinstance(addresses, list) or len(addresses) > 256:
        raise CollectorError("Protection inventory addresses must be a bounded list")
    normalized["addresses"] = [
        dict(item) for item in addresses if isinstance(item, Mapping)
    ]
    for key in ("configured_interfaces", "default_route_interfaces"):
        values = value.get(key, [])
        if not isinstance(values, list) or len(values) > 128:
            raise CollectorError(f"Protection inventory {key} must be a bounded list")
        normalized[key] = [str(item)[:64] for item in values]
    for key in ("virtualization", "recommendation"):
        item = value.get(key, {})
        normalized[key] = dict(item) if isinstance(item, Mapping) else {}
    normalized["selection_source"] = clean_optional(
        value.get("selection_source"), 128
    ) or "unknown"
    normalized["status"] = clean_optional(value.get("status"), 128) or "unknown"
    return normalized


def atomic_write_json(path: Path, value: Mapping[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    payload = json.dumps(value, indent=2, sort_keys=True) + "\n"
    with tempfile.NamedTemporaryFile(
        prefix=f".{path.name}.",
        dir=path.parent,
        mode="w",
        encoding="utf-8",
        delete=False,
    ) as handle:
        temporary = Path(handle.name)
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def protection_state_path(config: Mapping[str, Any]) -> Path:
    configured = Path(str(config["protection_inventory"]["state_file"]))
    default_state = Path(str(DEFAULTS["protection_inventory"]["state_file"]))
    state_db = Path(str(config["state_db"]))
    default_db = Path(str(DEFAULTS["state_db"]))
    if configured == default_state and state_db != default_db:
        return state_db.parent / default_state.name
    return configured


def deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key, value in base.items():
        merged[key] = deep_merge(value, {}) if isinstance(value, dict) else value
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config(path: Path) -> dict[str, Any]:
    try:
        supplied = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise CollectorError(f"Configuration file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise CollectorError(f"Invalid configuration JSON: {exc}") from exc
    if not isinstance(supplied, dict):
        raise CollectorError("Configuration root must be an object")
    config = deep_merge(DEFAULTS, supplied)
    validate_config(config)
    return config


def validate_config(config: Mapping[str, Any]) -> None:
    try:
        timer_policy.overrides(config, "server")
    except timer_policy.TimerPolicyError as exc:
        raise CollectorError(str(exc)) from exc
    lock_wait_seconds(config)
    lock_retry_policy(config)
    policy = config["policy"]
    for name in (
        "window_seconds",
        "failure_threshold",
        "distinct_accounts",
        "single_account_threshold",
        "incident_merge_seconds",
        "max_enforcement_age_days",
        "network_review_window_days",
        "network_review_distinct_ips",
        "network_escalation_distinct_ips",
        "network_escalation_active_days",
        "network_long_block_distinct_ips",
        "network_long_block_incidents",
        "network_long_block_active_days",
        "network_long_block_days",
        "network_severe_block_distinct_ips",
        "network_severe_block_incidents",
        "network_severe_block_days",
        "network_block_min_ipv4_prefix_length",
        "network_block_min_ipv6_prefix_length",
    ):
        if int(policy[name]) < 1:
            raise CollectorError(f"policy.{name} must be positive")
    for name, maximum in (
        ("network_block_min_ipv4_prefix_length", 32),
        ("network_block_min_ipv6_prefix_length", 128),
    ):
        value = int(policy[name])
        if value > maximum:
            raise CollectorError(
                f"policy.{name} must be between 1 and {maximum}"
            )
    if not str(policy.get("ban_duration", "")).strip():
        raise CollectorError("policy.ban_duration is required")
    if not str(policy.get("reason_prefix", "")).strip():
        raise CollectorError("policy.reason_prefix is required")
    trusted_cidrs = config.get("trusted_cidrs", [])
    if not isinstance(trusted_cidrs, list):
        raise CollectorError("trusted_cidrs must be a list")
    protection = config.get("enforcement_protection", {})
    if not isinstance(protection, Mapping):
        raise CollectorError("enforcement_protection must be an object")
    protected_cidrs = protection.get("protected_cidrs", [])
    if not isinstance(protected_cidrs, list):
        raise CollectorError(
            "enforcement_protection.protected_cidrs must be a list"
        )
    for label, values in (
        ("trusted_cidrs", trusted_cidrs),
        ("enforcement_protection.protected_cidrs", protected_cidrs),
    ):
        for cidr in values:
            try:
                ipaddress.ip_network(str(cidr), strict=False)
            except ValueError as exc:
                raise CollectorError(f"{label} contains invalid CIDR {cidr!r}") from exc
    try:
        ban_sync.validate_central_settings(config.get("ban_sync", {}))
    except (ban_sync.BanSyncError, TypeError, ValueError) as exc:
        raise CollectorError(str(exc)) from exc
    node = config.get("node", {})
    if not str(node.get("id", "")).strip():
        raise CollectorError("node.id is required")
    central_url = str(node.get("central_url", "")).strip()
    if central_url and urllib.parse.urlparse(central_url).scheme != "https":
        raise CollectorError("node.central_url must use https")
    context = config.get("abuse_context", {})
    for name in ("max_file_bytes", "max_line_bytes", "fallback_correlation_seconds"):
        if int(context.get(name, 0)) < 1:
            raise CollectorError(f"abuse_context.{name} must be positive")
    inventory = config.get("protection_inventory", {})
    if not isinstance(inventory, Mapping):
        raise CollectorError("protection_inventory must be an object")
    for name in (
        "max_file_bytes",
        "active_max_age_seconds",
        "stale_grace_seconds",
    ):
        if int(inventory.get(name, 0)) < 1:
            raise CollectorError(f"protection_inventory.{name} must be positive")
    if int(inventory["stale_grace_seconds"]) < int(
        inventory["active_max_age_seconds"]
    ):
        raise CollectorError(
            "protection_inventory.stale_grace_seconds must be at least "
            "active_max_age_seconds"
        )
    if not isinstance(inventory.get("incoming_globs", []), list):
        raise CollectorError("protection_inventory.incoming_globs must be a list")
    if not str(inventory.get("state_file", "")).strip():
        raise CollectorError("protection_inventory.state_file is required")
    network_reporting = config.get("network_reporting", {})
    for name in ("include_context_min_hostile_ips", "max_tuple_evidence"):
        if int(network_reporting.get(name, 0)) < 1:
            raise CollectorError(f"network_reporting.{name} must be positive")
    if network_reporting.get("automatic_cidr_blocking"):
        raise CollectorError(
            "network_reporting.automatic_cidr_blocking remains disabled; "
            "0.5.5.0 supports only audited operator-initiated CIDR decisions"
        )
    sshd_policy = config.get("sshd_policy", {})
    for name in (
        "window_seconds", "failure_threshold", "distinct_accounts",
        "single_account_threshold", "incident_merge_seconds",
    ):
        if int(sshd_policy.get(name, 0)) < 1:
            raise CollectorError(f"sshd_policy.{name} must be positive")
    web_policy = config.get("web_policy", {})
    for name in (
        "window_seconds", "suspicious_threshold", "distinct_targets",
        "high_volume_threshold", "high_volume_distinct_targets", "incident_merge_seconds",
    ):
        if int(web_policy.get(name, 0)) < 1:
            raise CollectorError(f"web_policy.{name} must be positive")
    persistent_wordpress = config.get("persistent_wordpress_policy", {})
    for name in (
        "window_seconds",
        "failure_threshold",
        "distinct_accounts",
        "single_account_threshold",
        "incident_merge_seconds",
    ):
        if int(persistent_wordpress.get(name, 0)) < 1:
            raise CollectorError(
                f"persistent_wordpress_policy.{name} must be positive"
            )
    for name in ("enabled", "abuse_reporting_enabled"):
        if not isinstance(persistent_wordpress.get(name), bool):
            raise CollectorError(
                f"persistent_wordpress_policy.{name} must be boolean"
            )
    validate_mail_account_policy(config.get("mail_account_policy", {}))
    validate_registration_abuse_policy(config.get("registration_abuse_policy", {}))
    site_mismatch = str(config.get("wordpress_drop", {}).get("site_mismatch", "warn"))
    if site_mismatch not in WORDPRESS_DROP_SITE_MISMATCH_MODES:
        raise CollectorError(
            "wordpress_drop.site_mismatch must be one of: "
            + ", ".join(WORDPRESS_DROP_SITE_MISMATCH_MODES)
        )
    batching = config["report_batching"]
    if not isinstance(batching.get("enabled"), bool):
        raise CollectorError(
            "report_batching.enabled must be boolean"
        )
    for name in (
        "grace_minutes",
        "max_candidate_incidents",
        "max_incidents_per_message",
        "max_messages_per_run",
    ):
        if int(batching.get(name, 0)) < 1:
            raise CollectorError(
                f"report_batching.{name} must be positive"
            )
    state_file = str(batching.get("state_file", "")).strip()
    if not state_file:
        raise CollectorError(
            "report_batching.state_file is required"
        )
    grouping = batching.get("grouping", {})
    for name, maximum in (
        ("minimum_ipv4_prefix_length", 32),
        ("minimum_ipv6_prefix_length", 128),
    ):
        try:
            value = int(grouping.get(name, -1))
        except (TypeError, ValueError) as exc:
            raise CollectorError(
                f"report_batching.grouping.{name} must be an integer"
            ) from exc
        if value < 0 or value > maximum:
            raise CollectorError(
                f"report_batching.grouping.{name} must be between 0 "
                f"and {maximum}"
            )
    ban_only = batching.get("ban_only", {})
    for name in (
        "asns",
        "cidrs",
        "user_agent_tokens",
    ):
        if not isinstance(ban_only.get(name, []), list):
            raise CollectorError(
                f"report_batching.ban_only.{name} must be a list"
            )
    if not isinstance(
        ban_only.get("allow_user_agent_only", False),
        bool,
    ):
        raise CollectorError(
            "report_batching.ban_only.allow_user_agent_only "
            "must be boolean"
        )
    for value in ban_only.get("asns", []):
        if int(value) < 1:
            raise CollectorError(
                "report_batching.ban_only.asns values "
                "must be positive"
            )
    for value in ban_only.get("cidrs", []):
        ipaddress.ip_network(str(value), strict=False)

    reporting = config["abuse_reporting"]
    if reporting.get("enabled") and not valid_email_header(str(reporting.get("from", ""))):
        raise CollectorError("abuse_reporting.from must contain a valid email address")
    for name in ("admin_copy", "recipient_override"):
        value = str(reporting.get(name, "")).strip()
        if value and not valid_email_header(value):
            raise CollectorError(f"abuse_reporting.{name} must contain a valid email address")
    test_mode = bool(reporting.get("test_mode"))
    override = str(reporting.get("recipient_override", "")).strip()
    if override and not test_mode:
        raise CollectorError("abuse_reporting.recipient_override requires test_mode=true")
    if test_mode and not override:
        raise CollectorError("abuse_reporting.test_mode requires recipient_override")
    for name in (
        "max_reports_per_run",
        "max_report_age_hours",
        "max_reports_per_recipient_per_day",
        "retry_backoff_minutes",
        "send_timeout_seconds",
    ):
        if int(reporting.get(name, 0)) < 1:
            raise CollectorError(f"abuse_reporting.{name} must be positive")
    if str(reporting.get("xarf_version", "4.2.0")) != "4.2.0":
        raise CollectorError(
            "abuse_reporting.xarf_version must be '4.2.0'"
        )
    if int(reporting.get("xarf_max_evidence_lines", 0)) < 1:
        raise CollectorError("abuse_reporting.xarf_max_evidence_lines must be positive")
    public_targets = reporting.get("public_target_ips", [])
    if not isinstance(public_targets, (list, Mapping)):
        raise CollectorError("abuse_reporting.public_target_ips must be a list or object")
    target_values: list[Any] = []
    if isinstance(public_targets, Mapping):
        for key, values in public_targets.items():
            if not isinstance(key, str) or not isinstance(values, list):
                raise CollectorError(
                    "abuse_reporting.public_target_ips object values must be lists"
                )
            target_values.extend(values)
    else:
        target_values.extend(public_targets)
    for value in target_values:
        try:
            ipaddress.ip_address(str(value))
        except ValueError as exc:
            raise CollectorError(
                f"abuse_reporting.public_target_ips contains invalid address: {value!r}"
            ) from exc
    if int(reporting.get("recipient_cooldown_minutes", 0)) < 0:
        raise CollectorError("abuse_reporting.recipient_cooldown_minutes cannot be negative")
    cutoff = str(reporting.get("report_not_before_utc", "")).strip()
    if cutoff:
        parse_time(cutoff)
    if reporting.get("enabled") and not test_mode and not cutoff:
        raise CollectorError(
            "abuse_reporting.report_not_before_utc is required when production reporting is enabled"
        )
    message_domain = str(reporting.get("message_id_domain", "")).strip()
    if not message_domain or any(character in message_domain for character in "\r\n <>@"):
        raise CollectorError("abuse_reporting.message_id_domain must be a safe DNS-style domain")


MAIL_PRIVACY_DOMAIN = "mail"
MAIL_ACCOUNT_KEY_RE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:account:)?[0-9a-f]{64}$")
MAIL_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,63}$")
MAIL_RULES = ("mail-account-slow-burn", "mail-protected-account-slow-burn")
MAIL_PROBE_RULE = "mail-account-probe"
ALL_MAIL_RULES = (*MAIL_RULES, MAIL_PROBE_RULE)
# Campaign kinds. Account-keyed campaigns are "known" (existence confirmed)
# or "unresolved" (no lookup answer: pre-0.5.7.0 behaviour); source-IP probe
# campaigns are "probe" (only nonexistent accounts) or "mixed" (the source
# also failed against existing mailboxes in the window).
MAIL_CAMPAIGN_KINDS = ("known", "unresolved", "mixed", "probe")
# Ingest classification that is local-dashboard only: never copied into
# abuse reports, XARF, CrowdSec reasons, or the review digest.
MAIL_PRIVATE_METADATA = frozenset({"account_exists", "failure_reason", "account_class", "account_lookup"})
REGISTRATION_RULES = (
    "wordpress-registration-abuse",
    "wordpress-registration-abuse-high-confidence",
)
REGISTRATION_EVENT_TYPE = "registration_abuse"
REGISTRATION_CONFIDENCES = ("low", "medium", "high")
WORDPRESS_DROP_SITE_MISMATCH_MODES = ("warn", "reject")


def mail_privacy_token(secret: bytes, node_id: str, account: str) -> str:
    """Return the agent's mail-domain HMAC token for ``account``.

    Must stay byte-for-byte identical to ``agent.privacy_token(..., "mail")`` so
    operator-listed protected mailboxes match ingested events.
    """
    material = f"{MAIL_PRIVACY_DOMAIN}\0{node_id}\0{account.casefold()}".encode("utf-8", "replace")
    return hmac.new(secret, material, hashlib.sha256).hexdigest()


MAIL_CAMPAIGN_DEFAULTS: dict[str, Any] = {
    "campaign_kind": "unresolved",
    "source_ip": None,
    "distinct_accounts": 1,
    "known_failures": 0,
    "probe_failures": 0,
}
# Known-account (valid mailbox) attacks lead every listing, then unresolved
# account campaigns, then source-IP probes.
MAIL_CAMPAIGN_ORDER = (
    "protected DESC, "
    "CASE campaign_kind WHEN 'known' THEN 0 WHEN 'unresolved' THEN 1 "
    "WHEN 'mixed' THEN 2 ELSE 3 END, "
    "CASE status WHEN 'enforcing' THEN 0 ELSE 1 END, "
    "distinct_source_ips DESC, last_seen_epoch DESC"
)


def mail_event_exists(row: Any) -> bool | None:
    """``account_exists`` from a stored mail event (None when absent/invalid)."""
    try:
        raw = row["metadata_json"]
    except (KeyError, IndexError, TypeError):
        return None
    try:
        metadata = json.loads(str(raw or "{}"))
    except json.JSONDecodeError:
        return None
    value = metadata.get("account_exists") if isinstance(metadata, Mapping) else None
    return value if isinstance(value, bool) else None


MAIL_CAMPAIGN_LABELS = {
    "known": "Valid mailbox attack",
    "unresolved": "Mailbox attack (existence unknown)",
    "mixed": "Account probing (also hit valid mailboxes)",
    "probe": "Account probing",
}


def mail_campaign_label(kind: Any) -> str:
    return MAIL_CAMPAIGN_LABELS.get(str(kind or "unresolved"), MAIL_CAMPAIGN_LABELS["unresolved"])


def mail_probe_campaign_key(site_id: str, source_ip: str) -> str:
    return f"{site_id}:probe-ip:{source_ip}"


def mail_campaign_id(account_key: str) -> str:
    """Non-reversible, export-safe identifier for one target-account campaign."""
    return hashlib.sha256(f"mail-campaign\0{account_key}".encode("utf-8")).hexdigest()[:16]


def validate_mail_label(label: Any, where: str) -> str:
    value = str(label if label is not None else "protected").strip() or "protected"
    # Labels are exported to status/dashboard/digest; never allow an address.
    if "@" in value or not MAIL_LABEL_RE.fullmatch(value):
        raise CollectorError(
            f"{where}: label must be a short non-address name (letters, digits, space, ._:-; no '@')"
        )
    return value


def normalize_protected_mail_tokens(entries: Any) -> dict[str, str]:
    if not isinstance(entries, list):
        raise CollectorError("mail_account_policy.protected_account_tokens must be a list")
    result: dict[str, str] = {}
    for index, entry in enumerate(entries):
        where = f"mail_account_policy.protected_account_tokens[{index}]"
        if isinstance(entry, str):
            token, label = entry, "protected"
        elif isinstance(entry, Mapping):
            token, label = entry.get("token", ""), entry.get("label", "protected")
        else:
            raise CollectorError(f"{where} must be a token string or {{token, label}} object")
        token = str(token).strip()
        prefix, _, digest = token.rpartition(":account:")
        normalized = f"{prefix}:account:{digest.lower()}" if prefix else digest.lower()
        if "@" in token or not MAIL_ACCOUNT_KEY_RE.fullmatch(normalized):
            raise CollectorError(
                f"{where}: expected SITE_ID:account:<64 hex> or <64 hex>; plaintext addresses are not accepted"
            )
        result[normalized] = validate_mail_label(label, where)
    return result


def validate_mail_account_policy(policy: Mapping[str, Any]) -> None:
    for name in (
        "window_seconds",
        "failure_threshold",
        "distinct_source_ips",
        "min_failures_per_ip",
        "protected_failure_threshold",
        "protected_distinct_source_ips",
        "incident_merge_seconds",
        "campaign_review_distinct_ips",
        "campaign_prefix_min_ips",
        "max_campaign_sample_ips",
        "probe_window_seconds",
        "probe_distinct_accounts",
        "probe_failure_threshold",
        "probe_review_distinct_accounts",
    ):
        try:
            value = int(policy.get(name, 0))
        except (TypeError, ValueError) as exc:
            raise CollectorError(f"mail_account_policy.{name} must be an integer") from exc
        if value < 1:
            raise CollectorError(f"mail_account_policy.{name} must be positive")
    for name in (
        "enabled", "crowdsec_enforcement", "abuse_reporting_enabled",
        "probe_enabled", "probe_crowdsec_enforcement", "probe_abuse_reporting_enabled",
    ):
        if not isinstance(policy.get(name), bool):
            raise CollectorError(f"mail_account_policy.{name} must be boolean")
    if int(policy["probe_distinct_accounts"]) < 2:
        raise CollectorError(
            "mail_account_policy.probe_distinct_accounts must be at least 2; "
            "one mistyped mailbox name is not a probe"
        )
    if not re.fullmatch(r"[1-9][0-9]*[smh]", str(policy.get("probe_ban_duration", ""))):
        raise CollectorError("mail_account_policy.probe_ban_duration must look like 72h")
    if int(policy["distinct_source_ips"]) < 2 or int(policy["protected_distinct_source_ips"]) < 2:
        raise CollectorError(
            "mail_account_policy distinct source IP thresholds must be at least 2; "
            "single-source mail brute force is fail2ban's job"
        )
    if not re.fullmatch(r"[1-9][0-9]*[smh]", str(policy.get("ban_duration", ""))):
        raise CollectorError("mail_account_policy.ban_duration must look like 168h")
    normalize_protected_mail_tokens(policy.get("protected_account_tokens", []))
    for name in ("protected_accounts_file", "privacy_key_file"):
        if not isinstance(policy.get(name, ""), str):
            raise CollectorError(f"mail_account_policy.{name} must be a string path")


def validate_registration_abuse_policy(policy: Mapping[str, Any]) -> None:
    for name in (
        "window_seconds",
        "event_threshold",
        "cross_site_distinct_sites",
        "high_confidence_event_threshold",
        "incident_merge_seconds",
        "campaign_review_distinct_ips",
        "campaign_prefix_min_ips",
        "max_campaign_sample_ips",
    ):
        value = policy.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise CollectorError(
                f"registration_abuse_policy.{name} must be a positive integer"
            )
    for name in ("enabled", "crowdsec_enforcement", "abuse_reporting_enabled"):
        if not isinstance(policy.get(name), bool):
            raise CollectorError(f"registration_abuse_policy.{name} must be boolean")
    for name in ("min_score", "high_confidence_score"):
        value = policy.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= float(value) <= 100:
            raise CollectorError(
                f"registration_abuse_policy.{name} must be a number from 0 to 100"
            )
    if float(policy["high_confidence_score"]) < float(policy["min_score"]):
        raise CollectorError(
            "registration_abuse_policy.high_confidence_score must not be below min_score"
        )
    confidences = policy.get("accepted_confidences")
    if (
        not isinstance(confidences, list)
        or not confidences
        or any(item not in REGISTRATION_CONFIDENCES for item in confidences)
    ):
        raise CollectorError(
            "registration_abuse_policy.accepted_confidences must be a non-empty "
            "list drawn from low, medium, high"
        )
    if int(policy["cross_site_distinct_sites"]) < 2:
        raise CollectorError(
            "registration_abuse_policy.cross_site_distinct_sites must be at least 2"
        )
    if not re.fullmatch(r"[1-9][0-9]*[smh]", str(policy.get("ban_duration", ""))):
        raise CollectorError("registration_abuse_policy.ban_duration must look like 168h")


def registration_evidence(metadata_json: Any) -> dict[str, Any]:
    """Access Guard assessment fields from stored event metadata (bounded)."""
    try:
        metadata = json.loads(str(metadata_json or "{}"))
    except (TypeError, ValueError):
        metadata = {}
    if not isinstance(metadata, dict):
        metadata = {}
    try:
        score = float(metadata.get("score", 0.0))
    except (TypeError, ValueError):
        score = 0.0
    if score != score or score in (float("inf"), float("-inf")):
        score = 0.0
    confidence = str(metadata.get("confidence", "low") or "low").strip().lower()
    if confidence not in REGISTRATION_CONFIDENCES:
        confidence = "low"
    raw_rules = metadata.get("rule_ids")
    rule_ids = [
        str(item)[:128] for item in raw_rules if isinstance(item, (str, int))
    ][:50] if isinstance(raw_rules, list) else []
    signature = str(metadata.get("fingerprint_signature", "") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", signature):
        signature = ""
    return {
        "score": score,
        "confidence": confidence,
        "rule_ids": rule_ids,
        "fingerprint_signature": signature,
        "policy_action": clean_optional(metadata.get("policy_action"), 64),
        "producer": clean_optional(metadata.get("producer"), 128),
    }


def wordpress_drop_site(path: Path) -> str | None:
    """Return <site> for .../drop/wordpress/<site>/incoming/<file>, else None."""
    parts = path.parts
    for index in range(len(parts) - 4, -1, -1):
        if (
            parts[index] == "drop"
            and parts[index + 1] == "wordpress"
            and parts[index + 3] == "incoming"
        ):
            return parts[index + 2]
    return None


def valid_email_header(value: str) -> bool:
    value = value.strip()
    if not value or "\r" in value or "\n" in value:
        return False
    _, address = email.utils.parseaddr(value)
    return bool(address and "@" in address and len(address) <= 254)


# Single addr-spec usable as a sendmail -f argument: dot-atom local part,
# dotted DNS domain, printable ASCII only, at most 254 characters.
ENVELOPE_SENDER_RE = re.compile(
    r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
)


def sendmail_argv(sendmail_path: Any, envelope_from: Any) -> list[str]:
    """Argv for an abuse-report sendmail call.

    With a valid abuse_reporting.from the envelope sender is set with
    "-f <address>" so bounces return to that address instead of the
    invoking user (root, rewritten by Postfix smtp_generic_maps). The
    address is its own argv element and no shell is involved. When from
    is missing/None the legacy argv is kept silently; when it is set but
    not a single valid addr-spec the legacy argv is kept and a warning is
    logged.
    """
    argv = [str(sendmail_path), "-t", "-oi"]
    if envelope_from is None:
        return argv
    value = envelope_from if isinstance(envelope_from, str) else str(envelope_from)
    if (
        len(value) <= 254
        and value.isascii()
        and not any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
        and ENVELOPE_SENDER_RE.fullmatch(value)
    ):
        return [str(sendmail_path), "-f", value, "-t", "-oi"]
    LOG.warning(
        "abuse_reporting.from is not a single valid email address (%r); "
        "sending without -f, so the envelope sender stays the invoking user",
        value[:254],
    )
    return argv


def ensure_parent(path: Path, mode: int = 0o750) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=mode)


LOCK_BUSY_MESSAGE = "Another collector process is already running"
MAX_LOCK_WAIT_SECONDS = 600


def lock_wait_seconds(config: Mapping[str, Any]) -> float:
    """Return the validated bounded wait for the shared collector lock."""
    value = config.get("lock_wait_seconds", 0)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CollectorError("lock_wait_seconds must be a number")
    if value < 0 or value > MAX_LOCK_WAIT_SECONDS:
        raise CollectorError(
            f"lock_wait_seconds must be between 0 and {MAX_LOCK_WAIT_SECONDS}"
        )
    return float(value)


MAX_LOCK_RETRY_ATTEMPTS = 10
MAX_LOCK_RETRY_BACKOFF_SECONDS = 120


def lock_retry_policy(config: Mapping[str, Any]) -> tuple[int, float]:
    """Return the validated (attempts, backoff seconds) lock retry policy."""
    attempts = config.get("lock_retry_attempts", 0)
    if isinstance(attempts, bool) or not isinstance(attempts, int):
        raise CollectorError("lock_retry_attempts must be an integer")
    if attempts < 0 or attempts > MAX_LOCK_RETRY_ATTEMPTS:
        raise CollectorError(
            f"lock_retry_attempts must be between 0 and {MAX_LOCK_RETRY_ATTEMPTS}"
        )
    backoff = config.get("lock_retry_backoff_seconds", 0)
    if isinstance(backoff, bool) or not isinstance(backoff, (int, float)):
        raise CollectorError("lock_retry_backoff_seconds must be a number")
    if backoff < 0 or backoff > MAX_LOCK_RETRY_BACKOFF_SECONDS:
        raise CollectorError(
            "lock_retry_backoff_seconds must be between 0 and "
            f"{MAX_LOCK_RETRY_BACKOFF_SECONDS}"
        )
    return attempts, float(backoff)


@contextlib.contextmanager
def process_lock(
    path: Path,
    wait_seconds: float = 0.0,
    poll_interval: float = 0.2,
    retry: tuple[int, float] = (0, 0.0),
) -> Iterator[None]:
    """Hold the exclusive collector lock, waiting at most ``wait_seconds``.

    The lock is shared with readers (dashboard snapshot, review digest) that
    take ``LOCK_SH`` and with other writers (report batcher, review
    processor). A bounded wait turns a short, expected overlap into a delay
    instead of a failed systemd start; a lock that stays busy past the bound
    still raises the historical ``LOCK_BUSY_MESSAGE`` so a genuinely stuck
    holder remains visible.

    ``retry`` is ``(attempts, backoff_seconds)``: after a full wait expires the
    caller sleeps ``backoff_seconds`` (doubling each time, capped at
    ``MAX_LOCK_RETRY_BACKOFF_SECONDS``) and waits again, up to ``attempts``
    more times, before raising. A ``wait_seconds`` of 0 always fails fast and
    ignores ``retry``.
    """
    ensure_parent(path)
    attempts, backoff = retry
    if wait_seconds <= 0:
        attempts = 0
    with path.open("a+", encoding="utf-8") as handle:
        started = time.monotonic()
        announced = False
        attempt = 0
        deadline = time.monotonic() + max(0.0, float(wait_seconds))
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    if attempt >= attempts:
                        raise CollectorError(LOCK_BUSY_MESSAGE) from exc
                    pause = min(
                        float(backoff) * (2 ** attempt),
                        float(MAX_LOCK_RETRY_BACKOFF_SECONDS),
                    )
                    attempt += 1
                    LOG.warning(
                        "Shared collector lock %s still busy after %gs; "
                        "retry %d/%d after %gs",
                        path, wait_seconds, attempt, attempts, pause,
                    )
                    time.sleep(pause)
                    deadline = time.monotonic() + max(0.0, float(wait_seconds))
                    continue
                if not announced:
                    LOG.info(
                        "Shared collector lock %s is busy; waiting up to %gs",
                        path,
                        wait_seconds,
                    )
                    announced = True
                time.sleep(max(0.01, min(poll_interval, deadline - time.monotonic())))
        if announced:
            LOG.info(
                "Acquired shared collector lock %s after %.1fs",
                path,
                time.monotonic() - started,
            )
        yield


def schema_is_current(path: Path) -> bool:
    """Return True when the state database was already migrated by this build.

    Read-only and lock-free: it opens the database with ``mode=ro`` and only
    compares the ``schema_version`` and ``schema_app_version`` stamps that
    ``StateDB.install()`` writes last, after every table and column exists. A
    missing file, a missing stamp (a database last touched by an older
    release), a stamp for another version, or any SQLite error (locked,
    corrupt, unreadable) returns False so the caller falls back to the full,
    locked migration.
    """
    try:
        if not path.is_file():
            return False
        uri = "file:" + urllib.parse.quote(str(path)) + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            rows = dict(conn.execute(
                "SELECT key, value FROM schema_meta"
                " WHERE key IN ('schema_version', 'schema_app_version')"
            ).fetchall())
        finally:
            conn.close()
    except (sqlite3.Error, OSError, ValueError):
        return False
    return (
        rows.get("schema_version") == str(SCHEMA_VERSION)
        and rows.get("schema_app_version") == APP_VERSION
    )


def backup_sqlite_database(source: Path, backup_dir: Path) -> Path | None:
    """Create a consistent SQLite backup before an in-place schema migration."""
    if not source.exists():
        return None
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_dir, 0o700)
    destination = backup_dir / source.name
    source_conn = sqlite3.connect(source)
    destination_conn = sqlite3.connect(destination)
    try:
        source_conn.execute("PRAGMA busy_timeout = 5000")
        source_conn.backup(destination_conn)
        destination_conn.commit()
    finally:
        destination_conn.close()
        source_conn.close()
    os.chmod(destination, 0o600)
    return destination


class StateDB:
    def __init__(self, path: Path) -> None:
        ensure_parent(path)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self.install()

    def close(self) -> None:
        self.conn.close()

    def install(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS batches (
                batch_uuid TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                source_host TEXT NOT NULL,
                site_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                original_path TEXT NOT NULL,
                archived_path TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                event_uuid TEXT PRIMARY KEY,
                batch_uuid TEXT NOT NULL REFERENCES batches(batch_uuid),
                occurred_epoch INTEGER NOT NULL,
                occurred_at TEXT NOT NULL,
                recorded_at TEXT,
                site_id TEXT NOT NULL,
                source_host TEXT NOT NULL,
                service TEXT NOT NULL DEFAULT 'wordpress',
                event_type TEXT NOT NULL,
                outcome TEXT NOT NULL,
                source_ip TEXT,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                transport_protocol TEXT,
                application_protocol TEXT,
                account_key TEXT,
                user_agent TEXT,
                request_method TEXT,
                request_path TEXT,
                request_id TEXT,
                metadata_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_ip_time
                ON events(source_ip, event_type, outcome, occurred_epoch);
            CREATE INDEX IF NOT EXISTS events_site_time
                ON events(site_id, occurred_epoch);
            CREATE TABLE IF NOT EXISTS incidents (
                incident_uuid TEXT PRIMARY KEY,
                source_ip TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                site_id TEXT,
                first_seen_epoch INTEGER NOT NULL,
                last_seen_epoch INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                event_count INTEGER NOT NULL,
                distinct_accounts INTEGER NOT NULL,
                site_count INTEGER NOT NULL,
                network_cidr TEXT,
                registered_cidr TEXT,
                asn INTEGER,
                asn_holder TEXT,
                network_class TEXT NOT NULL DEFAULT 'unknown',
                decision_status TEXT NOT NULL,
                decision_detail TEXT,
                report_status TEXT NOT NULL,
                report_detail TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS incidents_ip_time
                ON incidents(source_ip, rule_id, last_seen_epoch);
            CREATE INDEX IF NOT EXISTS incidents_network_time
                ON incidents(network_cidr, last_seen_epoch);
            CREATE INDEX IF NOT EXISTS incidents_registered_network_time
                ON incidents(registered_cidr, last_seen_epoch);
            CREATE TABLE IF NOT EXISTS incident_events (
                incident_uuid TEXT NOT NULL REFERENCES incidents(incident_uuid),
                event_uuid TEXT NOT NULL REFERENCES events(event_uuid),
                PRIMARY KEY (incident_uuid, event_uuid)
            );
            CREATE TABLE IF NOT EXISTS enrichment_cache (
                source_ip TEXT PRIMARY KEY,
                fetched_epoch INTEGER NOT NULL,
                expires_epoch INTEGER NOT NULL,
                network_cidr TEXT,
                network_name TEXT,
                asn INTEGER,
                asn_holder TEXT,
                abuse_emails_json TEXT NOT NULL,
                raw_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS report_attempts (
                attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_uuid TEXT NOT NULL REFERENCES incidents(incident_uuid),
                attempted_epoch INTEGER NOT NULL,
                attempted_at TEXT NOT NULL,
                recipient TEXT,
                status TEXT NOT NULL,
                detail TEXT,
                test_mode INTEGER NOT NULL DEFAULT 0,
                message_id TEXT
            );
            CREATE INDEX IF NOT EXISTS report_attempts_recipient_time
                ON report_attempts(recipient, test_mode, status, attempted_epoch);
            CREATE INDEX IF NOT EXISTS report_attempts_incident_time
                ON report_attempts(incident_uuid, attempted_epoch);
            CREATE TABLE IF NOT EXISTS review_actions (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_uuid TEXT NOT NULL UNIQUE,
                incident_uuid TEXT NOT NULL REFERENCES incidents(incident_uuid),
                action TEXT NOT NULL,
                operator TEXT NOT NULL,
                note TEXT,
                previous_report_status TEXT,
                new_report_status TEXT,
                previous_review_status TEXT,
                new_review_status TEXT,
                disposition TEXT,
                requested_at TEXT NOT NULL,
                applied_epoch INTEGER NOT NULL,
                applied_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS review_actions_incident_time
                ON review_actions(incident_uuid, applied_epoch DESC);
            CREATE INDEX IF NOT EXISTS review_actions_operator_time
                ON review_actions(operator, applied_epoch DESC);
            CREATE TABLE IF NOT EXISTS observation_files (
                file_uuid TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL UNIQUE,
                source_host TEXT NOT NULL,
                original_path TEXT NOT NULL,
                archived_path TEXT,
                imported_at TEXT NOT NULL,
                observation_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS network_observations (
                observation_uuid TEXT PRIMARY KEY,
                file_uuid TEXT NOT NULL REFERENCES observation_files(file_uuid),
                occurred_epoch INTEGER NOT NULL,
                occurred_at TEXT NOT NULL,
                source_host TEXT NOT NULL,
                request_id TEXT,
                source_ip TEXT NOT NULL,
                source_port INTEGER,
                destination_ip TEXT,
                destination_port INTEGER,
                transport_protocol TEXT,
                application_protocol TEXT,
                tls_protocol TEXT,
                host TEXT,
                server_name TEXT,
                request_method TEXT,
                request_uri TEXT,
                http_status INTEGER,
                user_agent TEXT,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS observations_request_id
                ON network_observations(request_id, source_ip);
            CREATE INDEX IF NOT EXISTS observations_ip_time
                ON network_observations(source_ip, occurred_epoch);
            CREATE TABLE IF NOT EXISTS incident_network_observations (
                incident_uuid TEXT NOT NULL REFERENCES incidents(incident_uuid),
                observation_uuid TEXT NOT NULL REFERENCES network_observations(observation_uuid),
                correlation_method TEXT NOT NULL,
                correlated_at TEXT NOT NULL,
                PRIMARY KEY (incident_uuid, observation_uuid)
            );
            CREATE TABLE IF NOT EXISTS network_cases (
                network_cidr TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'observing',
                hostile_ips INTEGER NOT NULL DEFAULT 0,
                incident_count INTEGER NOT NULL DEFAULT 0,
                event_count INTEGER NOT NULL DEFAULT 0,
                active_days INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT,
                last_seen TEXT,
                operator_note TEXT,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS network_case_incidents (
                network_cidr TEXT NOT NULL REFERENCES network_cases(network_cidr),
                incident_uuid TEXT NOT NULL REFERENCES incidents(incident_uuid),
                PRIMARY KEY (network_cidr, incident_uuid)
            );
            CREATE TABLE IF NOT EXISTS network_case_reports (
                report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_cidr TEXT NOT NULL REFERENCES network_cases(network_cidr),
                report_type TEXT NOT NULL,
                attempted_at TEXT NOT NULL,
                status TEXT NOT NULL,
                recipient TEXT,
                detail TEXT,
                message_id TEXT
            );
            CREATE TABLE IF NOT EXISTS network_review_actions (
                action_id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_uuid TEXT NOT NULL UNIQUE,
                network_cidr TEXT NOT NULL REFERENCES network_cases(network_cidr),
                proposal_cidr TEXT,
                proposal_revision TEXT,
                action TEXT NOT NULL,
                operator TEXT NOT NULL,
                note TEXT,
                previous_status TEXT,
                new_status TEXT,
                previous_review_status TEXT,
                new_review_status TEXT,
                disposition TEXT,
                requested_duration_days INTEGER NOT NULL DEFAULT 0,
                decision_status TEXT,
                decision_detail TEXT,
                requested_at TEXT NOT NULL,
                applied_epoch INTEGER NOT NULL,
                applied_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS network_review_actions_case_time
                ON network_review_actions(network_cidr, applied_epoch DESC);
            CREATE INDEX IF NOT EXISTS network_review_actions_operator_time
                ON network_review_actions(operator, applied_epoch DESC);
            CREATE TABLE IF NOT EXISTS node_protection_inventories (
                node_id TEXT PRIMARY KEY,
                inventory_uuid TEXT NOT NULL UNIQUE,
                payload_sha256 TEXT NOT NULL,
                generated_epoch INTEGER NOT NULL,
                generated_at TEXT NOT NULL,
                received_epoch INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                configured_mode TEXT NOT NULL,
                effective_mode TEXT NOT NULL,
                operator_confirmed INTEGER NOT NULL,
                selection_source TEXT,
                status TEXT,
                effective_cidrs_json TEXT NOT NULL,
                addresses_json TEXT NOT NULL,
                interfaces_json TEXT NOT NULL,
                virtualization_json TEXT NOT NULL,
                recommendation_json TEXT NOT NULL,
                original_path TEXT NOT NULL,
                archived_path TEXT,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS node_protection_inventory_generated
                ON node_protection_inventories(generated_epoch DESC);
            CREATE TABLE IF NOT EXISTS node_protection_inventory_history (
                inventory_uuid TEXT PRIMARY KEY,
                node_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                generated_epoch INTEGER NOT NULL,
                generated_at TEXT NOT NULL,
                received_epoch INTEGER NOT NULL,
                received_at TEXT NOT NULL,
                effective_cidrs_json TEXT NOT NULL,
                original_path TEXT NOT NULL,
                archived_path TEXT,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS node_protection_history_node_time
                ON node_protection_inventory_history(node_id, generated_epoch DESC);
            CREATE TABLE IF NOT EXISTS mail_account_campaigns (
                site_id TEXT NOT NULL,
                account_key TEXT NOT NULL,
                campaign_id TEXT NOT NULL UNIQUE,
                protected INTEGER NOT NULL DEFAULT 0,
                protected_label TEXT,
                status TEXT NOT NULL,
                failures INTEGER NOT NULL,
                distinct_source_ips INTEGER NOT NULL,
                enforced_source_ips INTEGER NOT NULL DEFAULT 0,
                failure_threshold INTEGER NOT NULL,
                distinct_ip_threshold INTEGER NOT NULL,
                window_seconds INTEGER NOT NULL,
                first_seen_epoch INTEGER NOT NULL,
                last_seen_epoch INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                protocols TEXT,
                sample_source_ips_json TEXT NOT NULL DEFAULT '[]',
                prefix_proposals_json TEXT NOT NULL DEFAULT '[]',
                asn_summary_json TEXT NOT NULL DEFAULT '[]',
                campaign_kind TEXT NOT NULL DEFAULT 'unresolved',
                source_ip TEXT,
                distinct_accounts INTEGER NOT NULL DEFAULT 1,
                known_failures INTEGER NOT NULL DEFAULT 0,
                probe_failures INTEGER NOT NULL DEFAULT 0,
                automatic_block INTEGER NOT NULL DEFAULT 0,
                review_status TEXT NOT NULL DEFAULT 'open',
                updated_at TEXT NOT NULL,
                PRIMARY KEY (site_id, account_key)
            );
            CREATE INDEX IF NOT EXISTS mail_account_campaigns_last_seen
                ON mail_account_campaigns(last_seen_epoch DESC);
            CREATE TABLE IF NOT EXISTS legacy_reports (
                marker_key TEXT PRIMARY KEY,
                source_ip TEXT NOT NULL,
                report_date TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                marker_path TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS legacy_reports_ip_date
                ON legacy_reports(source_ip, report_date);
            """
        )
        self.ensure_column("events", "service", "TEXT NOT NULL DEFAULT 'wordpress'")
        for name, definition in (
            ("campaign_kind", "TEXT NOT NULL DEFAULT 'unresolved'"),
            ("source_ip", "TEXT"),
            ("distinct_accounts", "INTEGER NOT NULL DEFAULT 1"),
            ("known_failures", "INTEGER NOT NULL DEFAULT 0"),
            ("probe_failures", "INTEGER NOT NULL DEFAULT 0"),
        ):
            self.ensure_column("mail_account_campaigns", name, definition)
        self.ensure_column("events", "source_port", "INTEGER")
        self.ensure_column("events", "destination_ip", "TEXT")
        self.ensure_column("events", "destination_port", "INTEGER")
        self.ensure_column("events", "transport_protocol", "TEXT")
        self.ensure_column("events", "application_protocol", "TEXT")
        self.ensure_column("events", "request_method", "TEXT")
        self.ensure_column("events", "request_id", "TEXT")
        self.ensure_column("incidents", "site_id", "TEXT")
        self.ensure_column("incidents", "registered_cidr", "TEXT")
        self.ensure_column("incidents", "next_report_after_epoch", "INTEGER NOT NULL DEFAULT 0")
        self.ensure_column("incidents", "report_sent_epoch", "INTEGER")
        self.ensure_column("incidents", "report_recipient", "TEXT")
        self.ensure_column("incidents", "report_message_id", "TEXT")
        self.ensure_column("incidents", "review_status", "TEXT NOT NULL DEFAULT 'open'")
        self.ensure_column("incidents", "review_disposition", "TEXT")
        self.ensure_column("incidents", "review_note", "TEXT")
        self.ensure_column("incidents", "review_updated_epoch", "INTEGER")
        self.ensure_column("incidents", "review_updated_at", "TEXT")
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS incidents_ip_rule_site_time
               ON incidents(source_ip, rule_id, site_id, last_seen_epoch)"""
        )
        self.conn.execute(
            """CREATE INDEX IF NOT EXISTS events_service_type_time
               ON events(service, event_type, occurred_epoch)"""
        )
        self.ensure_column(
            "network_cases", "suggested_block_days",
            "INTEGER NOT NULL DEFAULT 0",
        )
        self.ensure_column(
            "network_cases", "grouping_basis",
            "TEXT NOT NULL DEFAULT 'fallback'",
        )
        self.ensure_column("network_cases", "asns", "TEXT")
        self.ensure_column("network_cases", "network_classes", "TEXT")
        for name, definition in (
            ("proposal_cidr", "TEXT"),
            ("proposal_revision", "TEXT"),
            ("proposal_hostile_ips", "INTEGER NOT NULL DEFAULT 0"),
            ("proposal_incident_count", "INTEGER NOT NULL DEFAULT 0"),
            ("proposal_event_count", "INTEGER NOT NULL DEFAULT 0"),
            ("proposal_active_days", "INTEGER NOT NULL DEFAULT 0"),
            ("proposal_coverage_percent", "REAL NOT NULL DEFAULT 0"),
            ("proposal_basis", "TEXT"),
            ("review_status", "TEXT NOT NULL DEFAULT 'open'"),
            ("review_disposition", "TEXT"),
            ("review_note", "TEXT"),
            ("review_updated_epoch", "INTEGER"),
            ("review_updated_at", "TEXT"),
            ("decision_cidr", "TEXT"),
            ("decision_status", "TEXT"),
            ("decision_detail", "TEXT"),
            ("decision_duration_days", "INTEGER NOT NULL DEFAULT 0"),
            ("decision_applied_at", "TEXT"),
        ):
            self.ensure_column("network_cases", name, definition)
        self.conn.execute(
            """INSERT INTO schema_meta (key, value, updated_at)
               VALUES ('schema_version', ?, ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (str(SCHEMA_VERSION), utc_text()),
        )
        self.conn.execute(
            """INSERT INTO schema_meta (key, value, updated_at)
               VALUES ('schema_app_version', ?, ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
            (APP_VERSION, utc_text()),
        )
        self.conn.commit()

    def ensure_column(self, table: str, column: str, definition: str) -> None:
        columns = {str(row[1]) for row in self.conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def batch_exists(self, batch_uuid: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM batches WHERE batch_uuid = ?", (batch_uuid,)
        ).fetchone() is not None

    def import_batch(
        self,
        batch: Mapping[str, Any],
        digest: str,
        original_path: Path,
        events: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        source = batch["source"]
        imported: list[dict[str, Any]] = []
        with self.conn:
            self.conn.execute(
                """INSERT INTO batches
                (batch_uuid, sha256, source_host, site_id, created_at, imported_at, original_path)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    batch["batch_uuid"],
                    digest,
                    source["host"],
                    source["site_id"],
                    batch["created_at"],
                    utc_text(),
                    str(original_path),
                ),
            )
            for event in events:
                cursor = self.conn.execute(
                    """INSERT OR IGNORE INTO events
                    (event_uuid, batch_uuid, occurred_epoch, occurred_at, recorded_at,
                     site_id, source_host, service, event_type, outcome, source_ip,
                     source_port, destination_ip, destination_port, transport_protocol,
                     application_protocol, account_key, user_agent, request_method,
                     request_path, request_id, metadata_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event["event_uuid"],
                        batch["batch_uuid"],
                        event["occurred_epoch"],
                        event["occurred_at"],
                        event.get("recorded_at"),
                        source["site_id"],
                        source["host"],
                        source["service"],
                        event["event_type"],
                        event["outcome"],
                        event.get("source_ip"),
                        event.get("source_port"),
                        event.get("destination_ip"),
                        event.get("destination_port"),
                        event.get("transport_protocol"),
                        event.get("application_protocol"),
                        event.get("account_key") or event.get("account_hash"),
                        event.get("user_agent"),
                        event.get("request_method"),
                        event.get("request_path"),
                        event.get("request_id"),
                        json.dumps(event.get("metadata", {}), sort_keys=True, separators=(",", ":")),
                    ),
                )
                if cursor.rowcount == 1:
                    imported.append(dict(event))
        return imported

    def set_archive_path(self, batch_uuid: str, path: Path) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE batches SET archived_path = ? WHERE batch_uuid = ?",
                (str(path), batch_uuid),
            )

    def login_failures(self, source_ip: str, start_epoch: int, end_epoch: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT event_uuid, occurred_epoch, occurred_at, site_id, account_key,
                          user_agent, request_method, request_path, request_id
                   FROM events
                   WHERE source_ip = ?
                     AND event_type = 'login_failed'
                     AND outcome = 'denied'
                     AND occurred_epoch BETWEEN ? AND ?
                   ORDER BY occurred_epoch ASC, event_uuid ASC""",
                (source_ip, start_epoch, end_epoch),
            )
        )

    def persistent_wordpress_sources(
        self,
        start_epoch: int,
        end_epoch: int,
    ) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT e.site_id, e.source_ip,
                          COUNT(*) AS failures,
                          COUNT(DISTINCT e.account_key) AS accounts,
                          MAX(e.occurred_epoch) AS last_epoch
                   FROM events e
                   WHERE e.service = 'wordpress'
                     AND e.event_type = 'login_failed'
                     AND e.outcome = 'denied'
                     AND e.source_ip IS NOT NULL
                     AND e.occurred_epoch BETWEEN ? AND ?
                     AND NOT EXISTS (
                         SELECT 1
                         FROM incident_events ie
                         JOIN incidents i
                           ON i.incident_uuid = ie.incident_uuid
                         WHERE ie.event_uuid = e.event_uuid
                           AND i.rule_id IN (
                               'wordpress-credential-spray',
                               'wordpress-single-account-bruteforce'
                           )
                     )
                   GROUP BY e.site_id, e.source_ip
                   ORDER BY e.site_id, e.source_ip""",
                (start_epoch, end_epoch),
            )
        )
    def persistent_login_failures(
        self,
        source_ip: str,
        site_id: str,
        start_epoch: int,
        end_epoch: int,
    ) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT e.event_uuid, e.occurred_epoch, e.occurred_at,
                          e.site_id, e.account_key, e.user_agent,
                          e.request_method, e.request_path, e.request_id
                   FROM events e
                   WHERE e.source_ip = ?
                     AND e.site_id = ?
                     AND e.service = 'wordpress'
                     AND e.event_type = 'login_failed'
                     AND e.outcome = 'denied'
                     AND e.occurred_epoch BETWEEN ? AND ?
                     AND NOT EXISTS (
                         SELECT 1
                         FROM incident_events ie
                         JOIN incidents i
                           ON i.incident_uuid = ie.incident_uuid
                         WHERE ie.event_uuid = e.event_uuid
                           AND i.rule_id IN (
                               'wordpress-credential-spray',
                               'wordpress-single-account-bruteforce'
                           )
                     )
                   ORDER BY e.occurred_epoch ASC, e.event_uuid ASC""",
                (source_ip, site_id, start_epoch, end_epoch),
            )
        )
    def mail_account_failures(self, start_epoch: int, end_epoch: int) -> list[sqlite3.Row]:
        """Mail auth failures with a target-account token, oldest first."""
        return list(
            self.conn.execute(
                """SELECT event_uuid, occurred_epoch, occurred_at, site_id, account_key,
                          source_ip, source_port, destination_ip, destination_port,
                          transport_protocol, application_protocol, metadata_json
                   FROM events
                   WHERE service = 'mail'
                     AND event_type = 'mail_auth_failed'
                     AND outcome = 'denied'
                     AND source_ip IS NOT NULL
                     AND account_key IS NOT NULL
                     AND occurred_epoch BETWEEN ? AND ?
                   ORDER BY occurred_epoch ASC, event_uuid ASC""",
                (start_epoch, end_epoch),
            )
        )

    def registration_abuse_events(self, start_epoch: int, end_epoch: int) -> list[sqlite3.Row]:
        """Access Guard registration_abuse events from any WordPress site, oldest first."""
        return registration_abuse_event_rows(self.conn, start_epoch, end_epoch)

    def cached_asns(self, source_ips: Sequence[str]) -> dict[str, tuple[int | None, str | None]]:
        """ASN facts already known locally (no network lookups)."""
        return cached_asns_from(self.conn, source_ips)

    def upsert_mail_campaign(self, campaign: Mapping[str, Any]) -> None:
        columns = (
            "site_id", "account_key", "campaign_id", "protected", "protected_label",
            "status", "failures", "distinct_source_ips", "enforced_source_ips",
            "failure_threshold", "distinct_ip_threshold", "window_seconds",
            "first_seen_epoch", "last_seen_epoch", "first_seen", "last_seen",
            "protocols", "sample_source_ips_json", "prefix_proposals_json",
            "asn_summary_json", "campaign_kind", "source_ip", "distinct_accounts",
            "known_failures", "probe_failures", "updated_at",
        )
        updates = ", ".join(
            f"{name}=excluded.{name}" for name in columns if name not in {"site_id", "account_key", "campaign_id"}
        )
        with self.conn:
            self.conn.execute(
                f"""INSERT INTO mail_account_campaigns ({', '.join(columns)}, automatic_block)
                    VALUES ({', '.join('?' for _ in columns)}, 0)
                    ON CONFLICT(site_id, account_key) DO UPDATE SET {updates}, automatic_block=0""",
                tuple(campaign.get(name, MAIL_CAMPAIGN_DEFAULTS.get(name)) for name in columns),
            )

    def mail_campaigns(self, limit: int = 50, since_epoch: int = 0) -> list[dict[str, Any]]:
        """Export-safe campaign rows: the account token itself is never returned."""
        rows = self.conn.execute(
            f"""SELECT campaign_id, site_id, protected, protected_label, status, failures,
                      distinct_source_ips, enforced_source_ips, failure_threshold,
                      distinct_ip_threshold, window_seconds, first_seen, last_seen,
                      protocols, sample_source_ips_json, prefix_proposals_json,
                      asn_summary_json, campaign_kind, source_ip, distinct_accounts,
                      known_failures, probe_failures, automatic_block, review_status,
                      updated_at
               FROM mail_account_campaigns
               WHERE last_seen_epoch >= ?
               ORDER BY {MAIL_CAMPAIGN_ORDER}
               LIMIT ?""",
            (since_epoch, limit),
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            for name in ("sample_source_ips_json", "prefix_proposals_json", "asn_summary_json"):
                try:
                    item[name[:-5]] = json.loads(str(item.pop(name) or "[]"))
                except json.JSONDecodeError:
                    item[name[:-5]] = []
            item["protected"] = bool(item["protected"])
            item["automatic_block"] = False
            item["campaign_label"] = mail_campaign_label(item.get("campaign_kind"))
            result.append(item)
        return result

    def ssh_failures(self, source_ip: str, start_epoch: int, end_epoch: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT event_uuid, occurred_epoch, occurred_at, site_id, account_key,
                          source_port, destination_ip, destination_port,
                          transport_protocol, application_protocol, metadata_json
                   FROM events
                   WHERE source_ip = ?
                     AND service = 'sshd'
                     AND event_type = 'ssh_auth_failed'
                     AND outcome = 'denied'
                     AND occurred_epoch BETWEEN ? AND ?
                   ORDER BY occurred_epoch ASC, event_uuid ASC""",
                (source_ip, start_epoch, end_epoch),
            )
        )

    def web_probe_events(self, source_ip: str, start_epoch: int, end_epoch: int) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT event_uuid, occurred_epoch, occurred_at, site_id, account_key,
                          source_port, destination_ip, destination_port, transport_protocol,
                          application_protocol, request_method, request_path, request_id,
                          user_agent, metadata_json
                   FROM events
                   WHERE source_ip = ?
                     AND service = 'nginx'
                     AND event_type = 'web_probe'
                     AND outcome = 'denied'
                     AND occurred_epoch BETWEEN ? AND ?
                   ORDER BY occurred_epoch ASC, event_uuid ASC""",
                (source_ip, start_epoch, end_epoch),
            )
        )

    def materialize_web_probe_events(
        self,
        file_uuid: str,
        source_host: str,
        observations: Sequence[Mapping[str, Any]],
        policy: Mapping[str, Any],
    ) -> list[dict[str, Any]]:
        if not policy.get("enabled"):
            return []
        by_ip: dict[str, list[Mapping[str, Any]]] = {}
        for item in observations:
            by_ip.setdefault(str(item["source_ip"]), []).append(item)
        selected: list[tuple[Mapping[str, Any], str]] = []
        policy_denied_user_agents = tuple(
            str(value).strip().lower()
            for value in policy.get(
                "policy_denied_user_agents",
                ["meta-externalagent"],
            )
            if str(value).strip()
        )
        for source_ip, rows in by_ip.items():
            suspicious: list[tuple[Mapping[str, Any], str]] = []
            error_rows: list[Mapping[str, Any]] = []
            user_agents: dict[str, int] = {}
            targets: set[str] = set()
            for item in rows:
                raw = item.get("raw", {}) if isinstance(item.get("raw"), Mapping) else {}
                path = str(item.get("request_uri") or "")
                method = str(item.get("request_method") or "")
                user_agent = str(item.get("user_agent") or "")
                status = item.get("http_status")
                if is_authenticated_nextcloud_dav(raw, path, method, user_agent):
                    continue
                category = web_probe_category(path)
                if status == 444 and not category:
                    category = "nginx-denied-444"
                if category:
                    suspicious.append((item, category))
                if isinstance(status, int) and 400 <= status <= 599 and status not in {429, 444}:
                    error_rows.append(item)
                    targets.add(path)
                    user_agents[user_agent] = user_agents.get(user_agent, 0) + 1
            selected.extend(suspicious)
            dominant_ua = max(user_agents, key=user_agents.get) if user_agents else ""
            high_volume = (
                len(error_rows) >= int(policy["high_volume_threshold"])
                and len(targets) >= int(policy["high_volume_distinct_targets"])
                and not SEARCH_BOT_UA_RE.search(dominant_ua)
                and not any(
                    token in dominant_ua.lower()
                    for token in policy_denied_user_agents
                )
            )
            if high_volume:
                already = {str(item["observation_uuid"]) for item, _ in suspicious}
                selected.extend(
                    (item, "high-volume-web-scanner")
                    for item in error_rows[:500]
                    if str(item["observation_uuid"]) not in already
                )
        if not selected:
            return []
        batch_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"argent-sentinel:web-observations:{file_uuid}"))
        if self.batch_exists(batch_uuid):
            return []
        site_id = f"nginx-{source_host}"[:255]
        batch = {
            "schema_version": 1,
            "batch_uuid": batch_uuid,
            "created_at": utc_text(),
            "source": {
                "host": source_host,
                "site_id": site_id,
                "site_url": f"https://{source_host}/",
                "service": "nginx",
                "plugin_version": APP_VERSION,
            },
        }
        events: list[dict[str, Any]] = []
        for item, category in selected:
            path = str(item.get("request_uri") or "")
            host = str(item.get("host") or item.get("server_name") or source_host)
            events.append({
                "event_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"argent-sentinel:web-event:{item['observation_uuid']}")),
                "occurred_epoch": int(item["occurred_epoch"]),
                "occurred_at": str(item["occurred_at"]),
                "recorded_at": utc_text(),
                "event_type": "web_probe",
                "outcome": "denied",
                "source_ip": item.get("source_ip"),
                "source_port": item.get("source_port"),
                "destination_ip": item.get("destination_ip"),
                "destination_port": item.get("destination_port"),
                "transport_protocol": item.get("transport_protocol"),
                "application_protocol": item.get("application_protocol"),
                "account_key": f"{site_id}:probe:{category}",
                "user_agent": item.get("user_agent"),
                "request_method": item.get("request_method"),
                "request_path": path,
                "request_id": item.get("request_id"),
                "metadata": {
                    "probe_category": category,
                    "http_status": item.get("http_status"),
                    "host": host,
                    "observation_uuid": item.get("observation_uuid"),
                },
            })
        digest = hashlib.sha256((file_uuid + "\0web-events").encode()).hexdigest()
        return self.import_batch(batch, digest, Path(f"abuse-context:{file_uuid}"), events)

    def import_legacy_markers(self, state_dir: Path) -> dict[str, int]:
        imported = 0
        skipped = 0
        if not state_dir.exists():
            return {"imported": 0, "skipped": 0}
        for marker in sorted(state_dir.glob("*.sent"), key=str):
            name = marker.name[:-5]
            if len(name) < 12 or name[4:5] != "-" or name[7:8] != "-":
                skipped += 1
                continue
            report_date = name[:10]
            source_text = name[11:]
            try:
                dt.date.fromisoformat(report_date)
                try:
                    source_ip = str(ipaddress.ip_address(source_text))
                except ValueError:
                    # Some legacy report filenames sanitized IPv6 colons as
                    # underscores even though marker files normally retained
                    # the literal address.
                    source_ip = str(ipaddress.ip_address(source_text.replace("_", ":")))
            except (ValueError, TypeError):
                skipped += 1
                continue
            marker_key = hashlib.sha256(f"{report_date}\0{source_ip}".encode()).hexdigest()
            with self.conn:
                cursor = self.conn.execute(
                    """INSERT OR IGNORE INTO legacy_reports
                       (marker_key, source_ip, report_date, imported_at, marker_path)
                       VALUES (?, ?, ?, ?, ?)""",
                    (marker_key, source_ip, report_date, utc_text(), str(marker)),
                )
            imported += int(cursor.rowcount == 1)
        return {"imported": imported, "skipped": skipped}

    def legacy_report_match(self, source_ip: str, first_seen: str) -> sqlite3.Row | None:
        try:
            day = parse_time(first_seen).date()
        except CollectorError:
            return None
        dates = [(day + dt.timedelta(days=offset)).isoformat() for offset in (-1, 0, 1)]
        return self.conn.execute(
            """SELECT * FROM legacy_reports
               WHERE source_ip = ? AND report_date IN (?, ?, ?)
               ORDER BY report_date DESC LIMIT 1""",
            (source_ip, *dates),
        ).fetchone()

    def recent_incident(
        self,
        source_ip: str,
        rule_id: str,
        site_id: str | None = None,
    ) -> sqlite3.Row | None:
        if site_id is None:
            return self.conn.execute(
                """SELECT * FROM incidents
                   WHERE source_ip = ?
                     AND rule_id = ?
                     AND site_id IS NULL
                   ORDER BY last_seen_epoch DESC LIMIT 1""",
                (source_ip, rule_id),
            ).fetchone()
        return self.conn.execute(
            """SELECT * FROM incidents
               WHERE source_ip = ?
                 AND rule_id = ?
                 AND site_id = ?
               ORDER BY last_seen_epoch DESC LIMIT 1""",
            (source_ip, rule_id, site_id),
        ).fetchone()
    def create_or_merge_incident(
        self,
        source_ip: str,
        rule_id: str,
        rows: Sequence[sqlite3.Row],
        merge_seconds: int,
        *,
        site_id: str | None = None,
        initial_report_status: str = "pending",
        initial_report_detail: str | None = None,
    ) -> str:
        if not rows:
            raise CollectorError("Cannot create an incident without evidence")
        first_epoch = min(int(row["occurred_epoch"]) for row in rows)
        last_epoch = max(int(row["occurred_epoch"]) for row in rows)
        recent = self.recent_incident(source_ip, rule_id, site_id)
        if (
            recent is not None
            and first_epoch <= int(recent["last_seen_epoch"]) + merge_seconds
        ):
            incident_uuid = str(recent["incident_uuid"])
        else:
            incident_uuid = str(uuid.uuid4())
            now = utc_text()
            network = candidate_network(source_ip)
            with self.conn:
                self.conn.execute(
                    """INSERT INTO incidents
                    (incident_uuid, source_ip, rule_id, site_id,
                     first_seen_epoch, last_seen_epoch, first_seen, last_seen,
                     event_count, distinct_accounts, site_count,
                     network_cidr, decision_status, report_status, report_detail,
                     created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?,
                            'pending', ?, ?, ?, ?)""",
                    (
                        incident_uuid,
                        source_ip,
                        rule_id,
                        site_id,
                        first_epoch,
                        last_epoch,
                        epoch_text(first_epoch),
                        epoch_text(last_epoch),
                        network,
                        initial_report_status,
                        initial_report_detail,
                        now,
                        now,
                    ),
                )
        with self.conn:
            for row in rows:
                self.conn.execute(
                    "INSERT OR IGNORE INTO incident_events "
                    "(incident_uuid, event_uuid) VALUES (?, ?)",
                    (incident_uuid, row["event_uuid"]),
                )
            stats = self.conn.execute(
                """SELECT MIN(e.occurred_epoch) AS first_epoch,
                          MAX(e.occurred_epoch) AS last_epoch,
                          COUNT(*) AS event_count,
                          COUNT(DISTINCT e.account_key) AS distinct_accounts,
                          COUNT(DISTINCT e.site_id) AS site_count
                   FROM incident_events ie
                   JOIN events e ON e.event_uuid = ie.event_uuid
                   WHERE ie.incident_uuid = ?""",
                (incident_uuid,),
            ).fetchone()
            self.conn.execute(
                """UPDATE incidents SET
                    first_seen_epoch = ?, last_seen_epoch = ?,
                    first_seen = ?, last_seen = ?,
                    event_count = ?, distinct_accounts = ?, site_count = ?,
                    updated_at = ?
                   WHERE incident_uuid = ?""",
                (
                    stats["first_epoch"],
                    stats["last_epoch"],
                    epoch_text(stats["first_epoch"]),
                    epoch_text(stats["last_epoch"]),
                    stats["event_count"],
                    stats["distinct_accounts"],
                    stats["site_count"],
                    utc_text(),
                    incident_uuid,
                ),
            )
        return incident_uuid
    def pending_incidents(
        self,
        retry_dry_run: bool,
        retry_disabled_reports: bool,
        include_reports: bool = True,
    ) -> list[sqlite3.Row]:
        decision_states = ["pending", "failed"]
        report_states = ["pending", "failed", "deferred"]
        if retry_dry_run:
            decision_states.append("dry-run")
        if retry_disabled_reports:
            report_states.extend(["disabled", "no-contact"])
        decision_marks = ",".join("?" for _ in decision_states)
        report_marks = ",".join("?" for _ in report_states)
        now_epoch = int(utc_now().timestamp())
        if include_reports:
            query = f"""SELECT * FROM incidents
                        WHERE decision_status IN ({decision_marks})
                           OR (
                                report_status IN ({report_marks})
                                AND COALESCE(next_report_after_epoch, 0) <= ?
                            )
                        ORDER BY created_at ASC"""
            parameters = tuple(
                decision_states + report_states + [now_epoch]
            )
        else:
            query = f"""SELECT * FROM incidents
                        WHERE decision_status IN ({decision_marks})
                        ORDER BY created_at ASC"""
            parameters = tuple(decision_states)
        return list(self.conn.execute(query, parameters))

    def incident(self, incident_uuid: str) -> sqlite3.Row:
        row = self.conn.execute(
            "SELECT * FROM incidents WHERE incident_uuid = ?", (incident_uuid,)
        ).fetchone()
        if row is None:
            raise CollectorError(f"Incident not found: {incident_uuid}")
        return row

    def incident_evidence(self, incident_uuid: str) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """SELECT e.* FROM incident_events ie
                   JOIN events e ON e.event_uuid = ie.event_uuid
                   WHERE ie.incident_uuid = ?
                   ORDER BY e.occurred_epoch ASC, e.event_uuid ASC""",
                (incident_uuid,),
            )
        )

    def update_incident(self, incident_uuid: str, **values: Any) -> None:
        allowed = {
            "decision_status", "decision_detail", "report_status", "report_detail",
            "network_cidr", "registered_cidr", "asn", "asn_holder", "network_class",
            "next_report_after_epoch", "report_sent_epoch", "report_recipient",
            "report_message_id",
        }
        clean = {key: value for key, value in values.items() if key in allowed}
        if not clean:
            return
        clean["updated_at"] = utc_text()
        columns = ", ".join(f"{key} = ?" for key in clean)
        with self.conn:
            self.conn.execute(
                f"UPDATE incidents SET {columns} WHERE incident_uuid = ?",
                tuple(clean.values()) + (incident_uuid,),
            )


    def record_report_attempt(
        self,
        incident_uuid: str,
        recipients: Sequence[str],
        status: str,
        detail: str,
        *,
        test_mode: bool,
        message_id: str | None = None,
        attempted_epoch: int | None = None,
    ) -> None:
        epoch = int(attempted_epoch if attempted_epoch is not None else utc_now().timestamp())
        attempted_at = epoch_text(epoch)
        normalized = sorted({str(item).strip().lower() for item in recipients if str(item).strip()})
        rows: list[str | None] = normalized or [None]
        with self.conn:
            for recipient in rows:
                self.conn.execute(
                    """INSERT INTO report_attempts
                    (incident_uuid, attempted_epoch, attempted_at, recipient, status,
                     detail, test_mode, message_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        incident_uuid,
                        epoch,
                        attempted_at,
                        recipient,
                        status,
                        clean_optional(detail, 2000),
                        1 if test_mode else 0,
                        clean_optional(message_id, 255),
                    ),
                )

    def recipient_report_stats(
        self,
        recipient: str,
        *,
        test_mode: bool,
        since_epoch: int,
    ) -> tuple[int, int | None, int | None]:
        row = self.conn.execute(
            """SELECT COUNT(DISTINCT COALESCE(
                           message_id,
                           'attempt:' || attempt_id
                       )) AS sent_count,
                      MAX(attempted_epoch) AS last_sent_epoch,
                      MIN(attempted_epoch) AS oldest_sent_epoch
               FROM report_attempts
               WHERE recipient = ?
                 AND test_mode = ?
                 AND status = 'sent'
                 AND attempted_epoch >= ?""",
            (
                recipient.strip().lower(),
                1 if test_mode else 0,
                int(since_epoch),
            ),
        ).fetchone()
        count = int(row["sent_count"] or 0)
        last_epoch = (
            int(row["last_sent_epoch"])
            if row["last_sent_epoch"] is not None
            else None
        )
        oldest_epoch = (
            int(row["oldest_sent_epoch"])
            if row["oldest_sent_epoch"] is not None
            else None
        )
        return count, last_epoch, oldest_epoch

    def incident_sites(self, incident_uuid: str) -> list[str]:
        return [
            str(row[0])
            for row in self.conn.execute(
                """SELECT DISTINCT e.site_id
                   FROM incident_events ie
                   JOIN events e ON e.event_uuid = ie.event_uuid
                   WHERE ie.incident_uuid = ?
                   ORDER BY e.site_id ASC""",
                (incident_uuid,),
            )
        ]

    def recent_report_attempts(self, limit: int = 20) -> list[sqlite3.Row]:
        bounded = max(1, min(100, int(limit)))
        return list(
            self.conn.execute(
                """SELECT attempt_id, incident_uuid, attempted_at, recipient, status,
                          detail, test_mode, message_id
                   FROM report_attempts
                   ORDER BY attempt_id DESC LIMIT ?""",
                (bounded,),
            )
        )

    def import_observations(
        self,
        file_uuid: str,
        digest: str,
        source_host: str,
        original_path: Path,
        observations: Sequence[Mapping[str, Any]],
    ) -> int:
        imported = 0
        with self.conn:
            existing = self.conn.execute(
                "SELECT file_uuid FROM observation_files WHERE sha256 = ?", (digest,)
            ).fetchone()
            if existing is not None:
                return 0
            self.conn.execute(
                """INSERT INTO observation_files
                (file_uuid, sha256, source_host, original_path, imported_at, observation_count)
                VALUES (?, ?, ?, ?, ?, 0)""",
                (file_uuid, digest, source_host, str(original_path), utc_text()),
            )
            for item in observations:
                cursor = self.conn.execute(
                    """INSERT OR IGNORE INTO network_observations
                    (observation_uuid, file_uuid, occurred_epoch, occurred_at, source_host,
                     request_id, source_ip, source_port, destination_ip, destination_port,
                     transport_protocol, application_protocol, tls_protocol, host, server_name,
                     request_method, request_uri, http_status, user_agent, raw_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        item["observation_uuid"], file_uuid, item["occurred_epoch"],
                        item["occurred_at"], item["source_host"], item.get("request_id"),
                        item["source_ip"], item.get("source_port"), item.get("destination_ip"),
                        item.get("destination_port"), item.get("transport_protocol"),
                        item.get("application_protocol"), item.get("tls_protocol"),
                        item.get("host"), item.get("server_name"), item.get("request_method"),
                        item.get("request_uri"), item.get("http_status"), item.get("user_agent"),
                        json.dumps(item.get("raw", {}), sort_keys=True, separators=(",", ":")),
                    ),
                )
                imported += 1 if cursor.rowcount == 1 else 0
            self.conn.execute(
                "UPDATE observation_files SET observation_count = ? WHERE file_uuid = ?",
                (imported, file_uuid),
            )
        return imported

    def set_observation_archive_path(self, file_uuid: str, path: Path) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE observation_files SET archived_path = ? WHERE file_uuid = ?",
                (str(path), file_uuid),
            )

    def correlate_network_observations(self, fallback_seconds: int) -> int:
        linked = 0
        with self.conn:
            exact = self.conn.execute(
                """SELECT DISTINCT ie.incident_uuid, no.observation_uuid
                   FROM incident_events ie
                   JOIN events e ON e.event_uuid = ie.event_uuid
                   JOIN network_observations no
                     ON no.request_id = e.request_id AND no.source_ip = e.source_ip
                   WHERE e.request_id IS NOT NULL
                     AND NOT EXISTS (
                         SELECT 1 FROM incident_network_observations ino
                         WHERE ino.incident_uuid = ie.incident_uuid
                           AND ino.observation_uuid = no.observation_uuid
                     )"""
            ).fetchall()
            for row in exact:
                self.conn.execute(
                    """INSERT OR IGNORE INTO incident_network_observations
                    (incident_uuid, observation_uuid, correlation_method, correlated_at)
                    VALUES (?, ?, 'request-id', ?)""",
                    (row["incident_uuid"], row["observation_uuid"], utc_text()),
                )
                linked += 1

            approximate = self.conn.execute(
                """SELECT DISTINCT ie.incident_uuid, no.observation_uuid
                   FROM incident_events ie
                   JOIN events e ON e.event_uuid = ie.event_uuid
                   JOIN network_observations no
                     ON no.source_ip = e.source_ip
                    AND ABS(no.occurred_epoch - e.occurred_epoch) <= ?
                    AND (e.request_path IS NULL OR no.request_uri IS NULL
                         OR no.request_uri = e.request_path
                         OR no.request_uri LIKE e.request_path || '?%')
                   WHERE e.request_id IS NULL
                     AND NOT EXISTS (
                         SELECT 1 FROM incident_network_observations ino
                         WHERE ino.incident_uuid = ie.incident_uuid
                           AND ino.observation_uuid = no.observation_uuid
                     )""",
                (int(fallback_seconds),),
            ).fetchall()
            for row in approximate:
                self.conn.execute(
                    """INSERT OR IGNORE INTO incident_network_observations
                    (incident_uuid, observation_uuid, correlation_method, correlated_at)
                    VALUES (?, ?, 'timestamp-path', ?)""",
                    (row["incident_uuid"], row["observation_uuid"], utc_text()),
                )
                linked += 1
        return linked

    def incident_network_evidence(self, incident_uuid: str, limit: int = 20) -> list[sqlite3.Row]:
        bounded = max(1, min(100, int(limit)))
        return list(
            self.conn.execute(
                """SELECT no.*, ino.correlation_method
                   FROM incident_network_observations ino
                   JOIN network_observations no
                     ON no.observation_uuid = ino.observation_uuid
                   WHERE ino.incident_uuid = ?
                   ORDER BY no.occurred_epoch ASC, no.observation_uuid ASC
                   LIMIT ?""",
                (incident_uuid, bounded),
            )
        )

    def network_context(self, network_cidr: str, policy: Mapping[str, Any]) -> dict[str, Any]:
        cutoff = int(utc_now().timestamp()) - int(policy["network_review_window_days"]) * 86400
        effective = "COALESCE(NULLIF(registered_cidr, ''), network_cidr)"
        evidence_rows = list(
            self.conn.execute(
                f"""SELECT incident_uuid, source_ip, event_count,
                           first_seen, last_seen, last_seen_epoch
                    FROM incidents
                    WHERE {effective} = ? AND last_seen_epoch >= ?
                    ORDER BY last_seen_epoch, incident_uuid""",
                (network_cidr, cutoff),
            )
        )
        row = self.conn.execute(
            f"""SELECT COUNT(DISTINCT source_ip) AS hostile_ips,
                       COUNT(*) AS incident_count,
                       COALESCE(SUM(event_count), 0) AS event_count,
                       COUNT(DISTINCT substr(first_seen, 1, 10)) AS active_days,
                       MIN(first_seen) AS first_seen,
                       MAX(last_seen) AS last_seen,
                       GROUP_CONCAT(DISTINCT asn) AS asns,
                       GROUP_CONCAT(DISTINCT network_class) AS network_classes,
                       MAX(CASE WHEN registered_cidr IS NOT NULL
                                     AND registered_cidr != ''
                                THEN 1 ELSE 0 END) AS has_registered
                FROM incidents
                WHERE {effective} = ? AND last_seen_epoch >= ?""",
            (network_cidr, cutoff),
        ).fetchone()
        hostile_ips = int(row["hostile_ips"] or 0)
        incident_count = int(row["incident_count"] or 0)
        active_days = int(row["active_days"] or 0)
        status, suggested_days, _ = network_case_recommendation(
            policy, hostile_ips, incident_count, active_days,
        )
        proposal = network_block_proposal(network_cidr, evidence_rows, policy)
        existing = self.conn.execute(
            "SELECT * FROM network_cases WHERE network_cidr = ?",
            (network_cidr,),
        ).fetchone()
        review_status = "open"
        review_disposition = None
        review_note = None
        review_updated_epoch = None
        review_updated_at = None
        if existing is not None:
            previous_status = str(existing["status"])
            previous_revision = str(existing["proposal_revision"] or "")
            same_revision = previous_revision == str(proposal["proposal_revision"])
            if previous_status == "blocked":
                status = previous_status
                review_status = str(existing["review_status"] or "closed")
                review_disposition = existing["review_disposition"]
            elif same_revision and str(existing["review_status"] or "open") == "closed":
                status = previous_status
                review_status = "closed"
                review_disposition = existing["review_disposition"]
            elif previous_revision and not same_revision:
                review_disposition = "proposal-updated"
            review_note = existing["review_note"]
            review_updated_epoch = existing["review_updated_epoch"]
            review_updated_at = existing["review_updated_at"]
        return {
            "network_cidr": network_cidr,
            "hostile_ips": hostile_ips,
            "incident_count": incident_count,
            "event_count": int(row["event_count"] or 0),
            "active_days": active_days,
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "status": status,
            "suggested_block_days": suggested_days,
            "grouping_basis": "registered" if int(row["has_registered"] or 0) else "fallback",
            "asns": row["asns"],
            "network_classes": row["network_classes"],
            "operator_note": existing["operator_note"] if existing is not None else None,
            **proposal,
            "review_status": review_status,
            "review_disposition": review_disposition,
            "review_note": review_note,
            "review_updated_epoch": review_updated_epoch,
            "review_updated_at": review_updated_at,
            "decision_cidr": existing["decision_cidr"] if existing is not None else None,
            "decision_status": existing["decision_status"] if existing is not None else None,
            "decision_detail": existing["decision_detail"] if existing is not None else None,
            "decision_duration_days": int(existing["decision_duration_days"] or 0) if existing is not None else 0,
            "decision_applied_at": existing["decision_applied_at"] if existing is not None else None,
        }
    def sync_network_cases(self, policy: Mapping[str, Any]) -> int:
        changed = 0
        candidates = self.network_candidates(policy)
        now = utc_text()
        effective = "COALESCE(NULLIF(registered_cidr, ''), network_cidr)"
        with self.conn:
            for candidate in candidates:
                context = self.network_context(str(candidate["network_cidr"]), policy)
                current = self.conn.execute(
                    "SELECT status FROM network_cases WHERE network_cidr = ?",
                    (context["network_cidr"],),
                ).fetchone()
                status = context["status"]
                if current is not None and str(current["status"]) == "blocked":
                    status = str(current["status"])
                self.conn.execute(
                    """INSERT INTO network_cases
                    (network_cidr, status, hostile_ips, incident_count, event_count,
                     active_days, first_seen, last_seen, suggested_block_days,
                     grouping_basis, asns, network_classes, operator_note,
                     proposal_cidr, proposal_revision, proposal_hostile_ips,
                     proposal_incident_count, proposal_event_count,
                     proposal_active_days, proposal_coverage_percent,
                     proposal_basis, review_status, review_disposition,
                     review_note, review_updated_epoch, review_updated_at,
                     decision_cidr, decision_status, decision_detail,
                     decision_duration_days, decision_applied_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(network_cidr) DO UPDATE SET
                     status=excluded.status,
                     hostile_ips=excluded.hostile_ips,
                     incident_count=excluded.incident_count,
                     event_count=excluded.event_count,
                     active_days=excluded.active_days,
                     first_seen=excluded.first_seen,
                     last_seen=excluded.last_seen,
                     suggested_block_days=excluded.suggested_block_days,
                     grouping_basis=excluded.grouping_basis,
                     asns=excluded.asns,
                     network_classes=excluded.network_classes,
                     operator_note=excluded.operator_note,
                     proposal_cidr=excluded.proposal_cidr,
                     proposal_revision=excluded.proposal_revision,
                     proposal_hostile_ips=excluded.proposal_hostile_ips,
                     proposal_incident_count=excluded.proposal_incident_count,
                     proposal_event_count=excluded.proposal_event_count,
                     proposal_active_days=excluded.proposal_active_days,
                     proposal_coverage_percent=excluded.proposal_coverage_percent,
                     proposal_basis=excluded.proposal_basis,
                     review_status=excluded.review_status,
                     review_disposition=excluded.review_disposition,
                     review_note=excluded.review_note,
                     review_updated_epoch=excluded.review_updated_epoch,
                     review_updated_at=excluded.review_updated_at,
                     decision_cidr=excluded.decision_cidr,
                     decision_status=excluded.decision_status,
                     decision_detail=excluded.decision_detail,
                     decision_duration_days=excluded.decision_duration_days,
                     decision_applied_at=excluded.decision_applied_at,
                     updated_at=excluded.updated_at""",
                    (
                        context["network_cidr"], status, context["hostile_ips"],
                        context["incident_count"], context["event_count"],
                        context["active_days"], context["first_seen"],
                        context["last_seen"], context["suggested_block_days"],
                        context["grouping_basis"], context["asns"],
                        context["network_classes"], context["operator_note"],
                        context["proposal_cidr"], context["proposal_revision"],
                        context["proposal_hostile_ips"],
                        context["proposal_incident_count"],
                        context["proposal_event_count"],
                        context["proposal_active_days"],
                        context["proposal_coverage_percent"],
                        context["proposal_basis"], context["review_status"],
                        context["review_disposition"], context["review_note"],
                        context["review_updated_epoch"],
                        context["review_updated_at"], context["decision_cidr"],
                        context["decision_status"], context["decision_detail"],
                        context["decision_duration_days"],
                        context["decision_applied_at"], now,
                    ),
                )
                self.conn.execute(
                    f"""INSERT OR IGNORE INTO network_case_incidents(network_cidr, incident_uuid)
                        SELECT ?, incident_uuid FROM incidents WHERE {effective} = ?""",
                    (context["network_cidr"], context["network_cidr"]),
                )
                changed += 1
        return changed
    def network_cases(self, limit: int = 100) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT * FROM network_cases
               ORDER BY CASE status WHEN 'blocked' THEN 0
                                    WHEN 'long-block-review' THEN 1
                                    WHEN 'escalation-review' THEN 2
                                    WHEN 'review' THEN 3 ELSE 4 END,
                        hostile_ips DESC, last_seen DESC LIMIT ?""",
            (max(1, min(500, int(limit))),),
        ))
    def set_network_case(self, network_cidr: str, status: str, note: str | None) -> None:
        normalized = str(ipaddress.ip_network(network_cidr, strict=False))
        allowed = {"observing", "review", "escalation-review", "long-block-review", "blocked", "closed"}
        if status not in allowed:
            raise CollectorError(f"Unsupported network case status: {status}")
        context = self.network_context(normalized, DEFAULTS["policy"])
        with self.conn:
            self.conn.execute(
                """INSERT INTO network_cases
                (network_cidr, status, hostile_ips, incident_count, event_count,
                 active_days, first_seen, last_seen, suggested_block_days,
                 grouping_basis, asns, network_classes, operator_note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(network_cidr) DO UPDATE SET
                 status=excluded.status,
                 suggested_block_days=excluded.suggested_block_days,
                 grouping_basis=excluded.grouping_basis,
                 asns=excluded.asns,
                 network_classes=excluded.network_classes,
                 operator_note=excluded.operator_note,
                 updated_at=excluded.updated_at""",
                (
                    normalized, status, context["hostile_ips"], context["incident_count"],
                    context["event_count"], context["active_days"], context["first_seen"],
                    context["last_seen"], context["suggested_block_days"],
                    context["grouping_basis"], context["asns"], context["network_classes"],
                    clean_optional(note, 2000), utc_text(),
                ),
            )
    def network_case_incidents(self, network_cidr: str) -> list[sqlite3.Row]:
        return list(self.conn.execute(
            """SELECT i.* FROM network_case_incidents nci
               JOIN incidents i ON i.incident_uuid = nci.incident_uuid
               WHERE nci.network_cidr = ?
               ORDER BY i.last_seen_epoch DESC""",
            (network_cidr,),
        ))

    def network_report_sent(self, network_cidr: str, report_type: str) -> bool:
        return self.conn.execute(
            """SELECT 1 FROM network_case_reports
               WHERE network_cidr=? AND report_type=? AND status='sent' LIMIT 1""",
            (network_cidr, report_type),
        ).fetchone() is not None

    def network_report_sent_today(self, network_cidr: str, report_type: str) -> bool:
        return self.conn.execute(
            """SELECT 1 FROM network_case_reports
               WHERE network_cidr=? AND report_type=? AND status='sent'
                 AND substr(attempted_at, 1, 10) = substr(?, 1, 10)
               LIMIT 1""",
            (network_cidr, report_type, utc_text()),
        ).fetchone() is not None

    def record_network_report(
        self,
        network_cidr: str,
        report_type: str,
        status: str,
        recipient: str | None,
        detail: str,
        message_id: str | None,
    ) -> None:
        with self.conn:
            self.conn.execute(
                """INSERT INTO network_case_reports
                   (network_cidr, report_type, attempted_at, status, recipient, detail, message_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    network_cidr, report_type, utc_text(), status,
                    clean_optional(recipient, 1000), clean_optional(detail, 2000),
                    clean_optional(message_id, 255),
                ),
            )

    def cache_get(self, source_ip: str, now_epoch: int) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM enrichment_cache WHERE source_ip = ? AND expires_epoch > ?",
            (source_ip, now_epoch),
        ).fetchone()

    def cache_put(self, source_ip: str, data: Mapping[str, Any], cache_days: int) -> None:
        now = int(utc_now().timestamp())
        with self.conn:
            self.conn.execute(
                """INSERT INTO enrichment_cache
                (source_ip, fetched_epoch, expires_epoch, network_cidr, network_name,
                 asn, asn_holder, abuse_emails_json, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(source_ip) DO UPDATE SET
                 fetched_epoch=excluded.fetched_epoch, expires_epoch=excluded.expires_epoch,
                 network_cidr=excluded.network_cidr, network_name=excluded.network_name,
                 asn=excluded.asn, asn_holder=excluded.asn_holder,
                 abuse_emails_json=excluded.abuse_emails_json, raw_json=excluded.raw_json""",
                (
                    source_ip,
                    now,
                    now + max(1, cache_days) * 86400,
                    data.get("network_cidr"),
                    data.get("network_name"),
                    data.get("asn"),
                    data.get("asn_holder"),
                    json.dumps(data.get("abuse_emails", []), sort_keys=True),
                    json.dumps(data.get("raw", {}), sort_keys=True),
                ),
            )

    def import_protection_inventory(
        self,
        inventory: Mapping[str, Any],
        digest: str,
        original_path: Path,
    ) -> bool:
        generated = parse_time(inventory.get("generated_at"))
        generated_epoch = int(generated.timestamp())
        received = utc_now()
        received_epoch = int(received.timestamp())
        received_at = utc_text(received)
        node_id = str(inventory.get("node_id") or "").strip()
        inventory_uuid = str(uuid.UUID(str(inventory.get("inventory_uuid") or "")))
        raw_json = json.dumps(inventory, sort_keys=True, separators=(",", ":"))
        effective_json = json.dumps(
            inventory.get("effective_cidrs", []),
            sort_keys=True,
            separators=(",", ":"),
        )
        addresses_json = json.dumps(
            inventory.get("addresses", []),
            sort_keys=True,
            separators=(",", ":"),
        )
        interfaces_json = json.dumps(
            inventory.get("configured_interfaces", []),
            sort_keys=True,
            separators=(",", ":"),
        )
        virtualization_json = json.dumps(
            inventory.get("virtualization", {}),
            sort_keys=True,
            separators=(",", ":"),
        )
        recommendation_json = json.dumps(
            inventory.get("recommendation", {}),
            sort_keys=True,
            separators=(",", ":"),
        )
        with self.conn:
            self.conn.execute(
                """INSERT OR IGNORE INTO node_protection_inventory_history (
                    inventory_uuid, node_id, payload_sha256, generated_epoch,
                    generated_at, received_epoch, received_at,
                    effective_cidrs_json, original_path, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    inventory_uuid,
                    node_id,
                    digest,
                    generated_epoch,
                    utc_text(generated),
                    received_epoch,
                    received_at,
                    effective_json,
                    str(original_path),
                    raw_json,
                ),
            )
            current = self.conn.execute(
                "SELECT generated_epoch FROM node_protection_inventories WHERE node_id=?",
                (node_id,),
            ).fetchone()
            if current is not None and int(current[0]) > generated_epoch:
                return False
            self.conn.execute(
                """INSERT INTO node_protection_inventories (
                    node_id, inventory_uuid, payload_sha256, generated_epoch,
                    generated_at, received_epoch, received_at, enabled,
                    configured_mode, effective_mode, operator_confirmed,
                    selection_source, status, effective_cidrs_json,
                    addresses_json, interfaces_json, virtualization_json,
                    recommendation_json, original_path, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    inventory_uuid=excluded.inventory_uuid,
                    payload_sha256=excluded.payload_sha256,
                    generated_epoch=excluded.generated_epoch,
                    generated_at=excluded.generated_at,
                    received_epoch=excluded.received_epoch,
                    received_at=excluded.received_at,
                    enabled=excluded.enabled,
                    configured_mode=excluded.configured_mode,
                    effective_mode=excluded.effective_mode,
                    operator_confirmed=excluded.operator_confirmed,
                    selection_source=excluded.selection_source,
                    status=excluded.status,
                    effective_cidrs_json=excluded.effective_cidrs_json,
                    addresses_json=excluded.addresses_json,
                    interfaces_json=excluded.interfaces_json,
                    virtualization_json=excluded.virtualization_json,
                    recommendation_json=excluded.recommendation_json,
                    original_path=excluded.original_path,
                    archived_path=NULL,
                    raw_json=excluded.raw_json""",
                (
                    node_id,
                    inventory_uuid,
                    digest,
                    generated_epoch,
                    utc_text(generated),
                    received_epoch,
                    received_at,
                    1 if inventory.get("enabled") else 0,
                    str(inventory.get("configured_mode") or ""),
                    str(inventory.get("effective_mode") or ""),
                    1 if inventory.get("operator_confirmed") else 0,
                    clean_optional(inventory.get("selection_source"), 128),
                    clean_optional(inventory.get("status"), 128),
                    effective_json,
                    addresses_json,
                    interfaces_json,
                    virtualization_json,
                    recommendation_json,
                    str(original_path),
                    raw_json,
                ),
            )
        return True

    def set_protection_inventory_archive_path(
        self,
        inventory_uuid: str,
        path: Path,
    ) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE node_protection_inventory_history SET archived_path=? "
                "WHERE inventory_uuid=?",
                (str(path), inventory_uuid),
            )
            self.conn.execute(
                "UPDATE node_protection_inventories SET archived_path=? "
                "WHERE inventory_uuid=?",
                (str(path), inventory_uuid),
            )

    def protection_inventories(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT * FROM node_protection_inventories "
                "ORDER BY node_id"
            )
        )

    def counts(self) -> dict[str, int]:
        result: dict[str, int] = {}
        for table in (
            "batches",
            "events",
            "incidents",
            "network_observations",
            "network_cases",
            "node_protection_inventories",
        ):
            result[table] = int(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        result["pending_decisions"] = int(
            self.conn.execute("SELECT COUNT(*) FROM incidents WHERE decision_status IN ('pending','failed')").fetchone()[0]
        )
        result["pending_reports"] = int(
            self.conn.execute("SELECT COUNT(*) FROM incidents WHERE report_status IN ('pending','failed','deferred')").fetchone()[0]
        )
        return result

    def recent_incidents(self, limit: int = 20) -> list[sqlite3.Row]:
        limit = max(1, min(100, int(limit)))
        return list(
            self.conn.execute(
                """SELECT incident_uuid, source_ip, rule_id, site_id, first_seen, last_seen,
                          event_count, distinct_accounts, site_count, network_cidr,
                          registered_cidr, asn, asn_holder, network_class,
                          decision_status, decision_detail, report_status, report_detail,
                          next_report_after_epoch, report_sent_epoch, report_recipient,
                          report_message_id
                   FROM incidents ORDER BY last_seen_epoch DESC LIMIT ?""",
                (limit,),
            )
        )

    def network_candidates(self, policy: Mapping[str, Any]) -> list[dict[str, Any]]:
        cutoff = int(utc_now().timestamp()) - int(policy["network_review_window_days"]) * 86400
        review_ips = int(policy["network_review_distinct_ips"])
        effective = "COALESCE(NULLIF(registered_cidr, ''), network_cidr)"
        rows = self.conn.execute(
            f"""SELECT {effective} AS network_cidr,
                       COUNT(DISTINCT source_ip) AS hostile_ips,
                       COUNT(*) AS incident_count,
                       COALESCE(SUM(event_count), 0) AS event_count,
                       COUNT(DISTINCT substr(first_seen, 1, 10)) AS active_days,
                       MIN(first_seen) AS first_seen,
                       MAX(last_seen) AS last_seen,
                       GROUP_CONCAT(DISTINCT asn) AS asns,
                       GROUP_CONCAT(DISTINCT network_class) AS network_classes,
                       MAX(CASE WHEN registered_cidr IS NOT NULL AND registered_cidr != ''
                                THEN 1 ELSE 0 END) AS has_registered
                FROM incidents
                WHERE {effective} IS NOT NULL AND last_seen_epoch >= ?
                GROUP BY {effective}
                HAVING COUNT(DISTINCT source_ip) >= ?
                ORDER BY hostile_ips DESC, active_days DESC, last_seen DESC""",
            (cutoff, review_ips),
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            status, days, detail = network_case_recommendation(
                policy, int(row["hostile_ips"]), int(row["incident_count"]), int(row["active_days"]),
            )
            item["recommendation"] = status
            item["suggested_block_days"] = days
            item["recommendation_detail"] = detail
            item["grouping_basis"] = "registered" if int(row["has_registered"] or 0) else "fallback"
            item["automatic_block"] = False
            result.append(item)
        return result

def network_case_recommendation(
    policy: Mapping[str, Any], hostile_ips: int, incident_count: int, active_days: int,
) -> tuple[str, int, str]:
    if (
        hostile_ips >= int(policy["network_severe_block_distinct_ips"])
        and incident_count >= int(policy["network_severe_block_incidents"])
    ):
        days = int(policy["network_severe_block_days"])
        return "long-block-review", days, f"Severe distributed hostility; operator review required before a {days}-day block."
    if (
        hostile_ips >= int(policy["network_long_block_distinct_ips"])
        and incident_count >= int(policy["network_long_block_incidents"])
        and active_days >= int(policy["network_long_block_active_days"])
    ):
        days = int(policy["network_long_block_days"])
        return "long-block-review", days, f"Distributed or sequential hostility; operator review required before a {days}-day block."
    if hostile_ips >= int(policy["network_escalation_distinct_ips"]) or active_days >= int(policy["network_escalation_active_days"]):
        return "escalation-review", 0, "Network escalation criteria reached."
    if hostile_ips >= int(policy["network_review_distinct_ips"]):
        return "review", 0, "Network review threshold reached."
    return "observing", 0, "Below network review threshold."


def network_block_proposal(
    network_cidr: str,
    evidence_rows: Sequence[Mapping[str, Any]],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Return the strongest bounded, most-specific hostile CIDR proposal."""

    registered = ipaddress.ip_network(str(network_cidr), strict=False)
    boundary_prefix = int(
        policy[
            "network_block_min_ipv4_prefix_length"
            if registered.version == 4
            else "network_block_min_ipv6_prefix_length"
        ]
    )
    boundary_prefix = max(boundary_prefix, registered.prefixlen)
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in evidence_rows:
        try:
            address = ipaddress.ip_address(str(row["source_ip"]))
        except (ValueError, KeyError, TypeError):
            continue
        if address.version != registered.version or address not in registered:
            continue
        bounded = ipaddress.ip_network(
            f"{address}/{boundary_prefix}",
            strict=False,
        )
        groups.setdefault(str(bounded), []).append(row)

    if not groups:
        revision_payload = {
            "network_cidr": str(registered),
            "proposal_cidr": None,
            "source_ips": [],
            "incident_uuids": [],
        }
        revision = hashlib.sha256(
            json.dumps(revision_payload, sort_keys=True).encode("utf-8")
        ).hexdigest()
        return {
            "proposal_cidr": None,
            "proposal_revision": revision,
            "proposal_hostile_ips": 0,
            "proposal_incident_count": 0,
            "proposal_event_count": 0,
            "proposal_active_days": 0,
            "proposal_coverage_percent": 0.0,
            "proposal_basis": f"bounded-/{boundary_prefix}-no-evidence",
        }

    def group_score(item: tuple[str, list[Mapping[str, Any]]]) -> tuple[Any, ...]:
        cidr, rows = item
        sources = {str(row["source_ip"]) for row in rows}
        active_days = {
            value
            for row in rows
            for value in (
                str(row["first_seen"])[:10],
                str(row["last_seen"])[:10],
            )
            if value
        }
        last_epoch = max(int(row["last_seen_epoch"] or 0) for row in rows)
        return (len(sources), len(rows), len(active_days), last_epoch, cidr)

    bounded_cidr, selected = max(groups.items(), key=group_score)
    addresses = sorted(
        {
            ipaddress.ip_address(str(row["source_ip"]))
            for row in selected
        },
        key=int,
    )
    minimum = int(addresses[0])
    maximum = int(addresses[-1])
    width = addresses[0].max_prefixlen
    common_prefix = width - (minimum ^ maximum).bit_length()
    proposal_prefix = max(boundary_prefix, common_prefix, registered.prefixlen)
    proposal = ipaddress.ip_network((minimum, proposal_prefix), strict=False)
    if not proposal.subnet_of(registered):
        proposal = registered

    incident_ids = sorted(
        {str(row["incident_uuid"]) for row in selected}
    )
    source_ips = [str(address) for address in addresses]
    event_count = sum(int(row["event_count"] or 0) for row in selected)
    active_days = len(
        {
            value
            for row in selected
            for value in (
                str(row["first_seen"])[:10],
                str(row["last_seen"])[:10],
            )
            if value
        }
    )
    first_seen = min(str(row["first_seen"]) for row in selected)
    last_seen = max(str(row["last_seen"]) for row in selected)
    coverage = (len(addresses) / int(proposal.num_addresses)) * 100.0
    revision_payload = {
        "network_cidr": str(registered),
        "bounded_cidr": bounded_cidr,
        "proposal_cidr": str(proposal),
        "source_ips": source_ips,
        "incident_uuids": incident_ids,
        "event_count": event_count,
        "active_days": active_days,
        "first_seen": first_seen,
        "last_seen": last_seen,
    }
    revision = hashlib.sha256(
        json.dumps(revision_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "proposal_cidr": str(proposal),
        "proposal_revision": revision,
        "proposal_hostile_ips": len(addresses),
        "proposal_incident_count": len(selected),
        "proposal_event_count": event_count,
        "proposal_active_days": active_days,
        "proposal_coverage_percent": round(coverage, 8),
        "proposal_basis": (
            f"strongest-bounded-/{boundary_prefix}; source={bounded_cidr}"
        ),
    }


def epoch_text(epoch: int) -> str:
    return dt.datetime.fromtimestamp(int(epoch), UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# -- review-only campaign helpers ---------------------------------------------
# Module-level so the read-only dashboard snapshot and daily review digest can
# build the same registration-abuse campaign view as ``status`` from a
# ``mode=ro`` connection, without constructing a (writable) Collector.

def registration_abuse_event_rows(
    connection: sqlite3.Connection,
    start_epoch: int,
    end_epoch: int,
) -> list[sqlite3.Row]:
    """Access Guard registration_abuse events from any WordPress site, oldest first."""
    return list(
        connection.execute(
            """SELECT event_uuid, occurred_epoch, occurred_at, site_id, account_key,
                      source_ip, outcome, user_agent, request_method, request_path,
                      request_id, metadata_json
               FROM events
               WHERE service = 'wordpress'
                 AND event_type = 'registration_abuse'
                 AND source_ip IS NOT NULL
                 AND occurred_epoch BETWEEN ? AND ?
               ORDER BY occurred_epoch ASC, event_uuid ASC""",
            (start_epoch, end_epoch),
        )
    )


def cached_asns_from(
    connection: sqlite3.Connection,
    source_ips: Sequence[str],
) -> dict[str, tuple[int | None, str | None]]:
    """ASN facts already known locally (no network lookups)."""
    result: dict[str, tuple[int | None, str | None]] = {}
    values = sorted(set(source_ips))
    for offset in range(0, len(values), 500):
        chunk = values[offset:offset + 500]
        marks = ",".join("?" for _ in chunk)
        for row in connection.execute(
            f"SELECT source_ip, asn, asn_holder FROM enrichment_cache WHERE source_ip IN ({marks})",
            chunk,
        ):
            result[str(row["source_ip"])] = (row["asn"], row["asn_holder"])
        for row in connection.execute(
            f"""SELECT source_ip, asn, asn_holder FROM incidents
                WHERE asn IS NOT NULL AND source_ip IN ({marks})""",
            chunk,
        ):
            result.setdefault(str(row["source_ip"]), (row["asn"], row["asn_holder"]))
    return result


def bounded_prefix_proposals(
    per_ip: Mapping[str, Sequence[Any]],
    minimum_ips: int,
    ipv4_boundary: int,
    ipv6_boundary: int,
) -> list[dict[str, Any]]:
    """Review-only bounded prefix aggregation for one campaign."""
    groups: dict[str, list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = {}
    failures: dict[str, int] = {}
    for source_ip, rows in per_ip.items():
        address = ipaddress.ip_address(source_ip)
        boundary = int(ipv4_boundary if address.version == 4 else ipv6_boundary)
        bounded = str(ipaddress.ip_network(f"{address}/{boundary}", strict=False))
        groups.setdefault(bounded, []).append(address)
        failures[bounded] = failures.get(bounded, 0) + len(rows)
    proposals: list[dict[str, Any]] = []
    for bounded, addresses in groups.items():
        if len(addresses) < int(minimum_ips):
            continue
        network = ipaddress.ip_network(bounded)
        ordered = sorted(addresses, key=int)
        low, high = int(ordered[0]), int(ordered[-1])
        common = ordered[0].max_prefixlen - (low ^ high).bit_length()
        proposal = ipaddress.ip_network((low, max(common, network.prefixlen)), strict=False)
        proposals.append({
            "bounded_cidr": bounded,
            "proposal_cidr": str(proposal),
            "source_ips": len(ordered),
            "failures": failures[bounded],
            "review_only": True,
        })
    proposals.sort(key=lambda item: (-item["source_ips"], -item["failures"], item["proposal_cidr"]))
    return proposals


def asn_groups(
    source_ips: Sequence[str],
    known: Mapping[str, tuple[Any, Any]],
) -> list[dict[str, Any]]:
    """Review-only ASN grouping from already-known enrichment facts."""
    groups: dict[Any, dict[str, Any]] = {}
    for source_ip in source_ips:
        asn, holder = known.get(source_ip, (None, None))
        if asn is None:
            continue
        item = groups.setdefault(asn, {"asn": asn, "asn_holder": holder, "source_ips": 0, "review_only": True})
        item["source_ips"] += 1
    return sorted(groups.values(), key=lambda item: (-item["source_ips"], str(item["asn"])))


def summarize_registration_campaigns(
    by_ip: Mapping[str, Sequence[tuple[Any, Mapping[str, Any]]]],
    policy: Mapping[str, Any],
    ipv4_boundary: int,
    ipv6_boundary: int,
    known_asns: Any,
) -> list[dict[str, Any]]:
    """Group registration_abuse evidence by Access Guard fingerprint signature.

    ``by_ip`` is the policy window keyed by (untrusted) source IP, as built by
    ``Collector.registration_abuse_window``. ``known_asns`` is a callable that
    maps a list of IPs to cached ``(asn, holder)`` facts. Output is review-only.
    """
    groups: dict[str, dict[str, list[Any]]] = {}
    details: dict[str, dict[str, Any]] = {}
    for source_ip, rows in by_ip.items():
        for row, evidence in rows:
            signature = evidence["fingerprint_signature"]
            if not signature:
                continue
            groups.setdefault(signature, {}).setdefault(source_ip, []).append(row)
            detail = details.setdefault(signature, {"sites": set(), "denied": 0, "rule_ids": {}})
            detail["sites"].add(str(row["site_id"]))
            if str(row["outcome"]) == "denied":
                detail["denied"] += 1
            for rule in evidence["rule_ids"]:
                detail["rule_ids"][rule] = detail["rule_ids"].get(rule, 0) + 1
    campaigns: list[dict[str, Any]] = []
    minimum = int(policy["campaign_review_distinct_ips"])
    sample_limit = int(policy["max_campaign_sample_ips"])
    for signature, per_ip in groups.items():
        if len(per_ip) < minimum:
            continue
        detail = details[signature]
        all_rows = [row for rows in per_ip.values() for row in rows]
        ranked = sorted(per_ip, key=lambda ip: (-len(per_ip[ip]), ip))
        top_rules = sorted(detail["rule_ids"].items(), key=lambda item: (-item[1], item[0]))
        campaigns.append({
            "fingerprint_signature": signature,
            "status": "review",
            "events": len(all_rows),
            "denied_events": int(detail["denied"]),
            "distinct_source_ips": len(per_ip),
            "sites": sorted(detail["sites"]),
            "first_seen": epoch_text(min(int(row["occurred_epoch"]) for row in all_rows)),
            "last_seen": epoch_text(max(int(row["occurred_epoch"]) for row in all_rows)),
            "top_rule_ids": [rule for rule, _ in top_rules[:10]],
            "sample_source_ips": ranked[:sample_limit],
            "prefix_proposals": bounded_prefix_proposals(
                per_ip, int(policy["campaign_prefix_min_ips"]), ipv4_boundary, ipv6_boundary,
            ),
            "asn_summary": asn_groups(list(per_ip), known_asns(list(per_ip))),
            "review_only": True,
        })
    campaigns.sort(key=lambda item: (-item["distinct_source_ips"], -item["events"], item["fingerprint_signature"]))
    return campaigns


def read_registration_abuse_campaigns(
    connection: sqlite3.Connection,
    supplied_config: Mapping[str, Any],
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Read-only registration-abuse campaign view for dashboards and digests.

    ``supplied_config`` is the raw collector.json (defaults are merged here).
    Mirrors ``Collector.registration_abuse_campaigns``: empty while the policy
    is disabled, trusted_cidrs excluded, prefix/ASN groupings review-only.
    Never writes, never performs network lookups, never proposes automatic
    range or ASN bans.
    """
    config = deep_merge(DEFAULTS, supplied_config if isinstance(supplied_config, Mapping) else {})
    policy = config["registration_abuse_policy"]
    summary: dict[str, Any] = {
        "enabled": bool(policy.get("enabled")),
        "crowdsec_enforcement": bool(policy.get("crowdsec_enforcement")),
        "window_seconds": int(policy.get("window_seconds", 86400)),
        "campaigns": [],
    }
    if not summary["enabled"]:
        return summary
    try:
        trusted = [ipaddress.ip_network(str(cidr), strict=False) for cidr in config["trusted_cidrs"]]
    except ValueError:
        trusted = []
    end_epoch = int(now_epoch if now_epoch is not None else utc_now().timestamp())
    start_epoch = end_epoch - int(policy["window_seconds"])
    by_ip: dict[str, list[tuple[Any, dict[str, Any]]]] = {}
    try:
        rows = registration_abuse_event_rows(connection, start_epoch, end_epoch)
    except sqlite3.OperationalError:
        return summary
    for row in rows:
        source_ip = str(row["source_ip"])
        try:
            address = ipaddress.ip_address(source_ip)
        except ValueError:
            continue
        if any(address in network for network in trusted):
            continue
        by_ip.setdefault(source_ip, []).append((row, registration_evidence(row["metadata_json"])))

    def known(source_ips: Sequence[str]) -> Mapping[str, tuple[Any, Any]]:
        try:
            return cached_asns_from(connection, source_ips)
        except sqlite3.OperationalError:
            return {}

    summary["campaigns"] = summarize_registration_campaigns(
        by_ip,
        policy,
        int(config["policy"]["network_block_min_ipv4_prefix_length"]),
        int(config["policy"]["network_block_min_ipv6_prefix_length"]),
        known,
    )
    return summary


def candidate_network(source_ip: str) -> str | None:
    try:
        address = ipaddress.ip_address(source_ip)
    except ValueError:
        return None
    prefix = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))


def validate_uuid(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise CollectorError(f"{name} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise CollectorError(f"Invalid {name}") from exc
    return str(parsed)


BATCH_SERVICES = frozenset({"wordpress", "sshd", "fail2ban", "mail"})


def normalize_batch(raw: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not isinstance(raw, dict):
        raise CollectorError("Batch root must be an object")
    if raw.get("schema_version") != 1:
        raise CollectorError("Unsupported batch schema_version")
    batch_uuid = validate_uuid(raw.get("batch_uuid"), "batch_uuid")
    created_at = utc_text(parse_time(raw.get("created_at")))
    source = raw.get("source")
    if not isinstance(source, dict):
        raise CollectorError("Batch source must be an object")
    normalized_source: dict[str, str] = {}
    for key in ("host", "site_id", "site_url", "service", "plugin_version"):
        value = source.get(key)
        if not isinstance(value, str) or not value.strip():
            raise CollectorError(f"Batch source.{key} is required")
        normalized_source[key] = value.strip()[:512]
    # ``mail`` (Dovecot + Postfix SASL) is accepted observe-only: events are
    # stored but no policy evaluates ``mail_auth_failed`` yet.
    if normalized_source["service"] not in BATCH_SERVICES:
        raise CollectorError("Unsupported batch source service")
    raw_events = raw.get("events")
    if not isinstance(raw_events, list) or not raw_events:
        raise CollectorError("Batch events must be a non-empty array")
    events: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_event in raw_events:
        event = normalize_event(raw_event, normalized_source["site_id"], normalized_source["service"])
        if event["event_uuid"] in seen:
            raise CollectorError("Duplicate event_uuid inside batch")
        seen.add(event["event_uuid"])
        events.append(event)
    return (
        {
            "schema_version": 1,
            "batch_uuid": batch_uuid,
            "created_at": created_at,
            "source": normalized_source,
        },
        events,
    )


def normalize_event(raw: Any, site_id: str, service: str = "wordpress") -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CollectorError("Event must be an object")
    event_uuid = validate_uuid(raw.get("event_uuid"), "event_uuid")
    occurred = parse_time(raw.get("occurred_at"))
    recorded_value = raw.get("recorded_at")
    recorded = utc_text(parse_time(recorded_value)) if recorded_value else None
    event_type = str(raw.get("event_type", "")).strip()[:64]
    outcome = str(raw.get("outcome", "")).strip()[:32]
    if not event_type or not outcome:
        raise CollectorError("Event type and outcome are required")
    source_ip: str | None = None
    if raw.get("source_ip") not in (None, ""):
        try:
            source_ip = str(ipaddress.ip_address(str(raw["source_ip"])))
        except ValueError as exc:
            raise CollectorError("Event contains malformed source_ip") from exc
    user_id = raw.get("wordpress_user_id")
    username = raw.get("username")
    account_key: str | None = None
    if service == "wordpress":
        if user_id is not None:
            try:
                numeric_id = int(user_id)
            except (TypeError, ValueError) as exc:
                raise CollectorError("wordpress_user_id must be an integer") from exc
            if numeric_id > 0:
                account_key = f"{site_id}:user:{numeric_id}"
        elif isinstance(username, str) and username.strip():
            account_key = f"{site_id}:login:{username.strip().casefold()}"
    else:
        account_token = str(
            raw.get("account_key")
            or raw.get("account_hash")
            or ""
        ).strip().lower()
        if account_token:
            if not re.fullmatch(r"[0-9a-f]{64}", account_token):
                raise CollectorError(
                    "Non-WordPress account token must be a SHA-256 hex value"
                )
            account_key = f"{site_id}:account:{account_token}"
    request = raw.get("request") if isinstance(raw.get("request"), dict) else {}
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    return {
        "event_uuid": event_uuid,
        "site_id": site_id,
        "service": service,
        "occurred_epoch": int(occurred.timestamp()),
        "occurred_at": utc_text(occurred),
        "recorded_at": recorded,
        "event_type": event_type,
        "outcome": outcome,
        "source_ip": source_ip,
        "source_port": normalize_port(raw.get("source_port")),
        "destination_ip": normalize_ip_optional(raw.get("destination_ip")),
        "destination_port": normalize_port(raw.get("destination_port")),
        "transport_protocol": clean_protocol(raw.get("transport_protocol")),
        "application_protocol": clean_protocol(raw.get("application_protocol")),
        "account_key": account_key,
        "user_agent": clean_optional(raw.get("user_agent"), 512),
        "request_method": clean_optional(request.get("method"), 16),
        "request_path": clean_optional(request.get("path"), 1024),
        "request_id": normalize_request_id(request.get("request_id") or metadata.get("request_id")),
        "metadata": metadata,
    }


def normalize_network_observation(raw: Any, default_source_host: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CollectorError("Abuse-context observation must be an object")
    timestamp = first_value(raw, "occurred_at", "timestamp", "time", "time_iso8601", "@timestamp")
    occurred = parse_time(timestamp)
    source_value = first_value(raw, "source_ip", "remote_addr", "client_ip")
    if source_value is None:
        raise CollectorError("Abuse-context observation is missing source_ip")
    try:
        source_ip = str(ipaddress.ip_address(str(source_value)))
    except ValueError as exc:
        raise CollectorError("Abuse-context observation contains malformed source_ip") from exc
    destination_ip = None
    destination_value = first_value(raw, "destination_ip", "server_addr", "local_addr")
    if destination_value is not None:
        try:
            destination_ip = str(ipaddress.ip_address(str(destination_value)))
        except ValueError as exc:
            raise CollectorError("Abuse-context observation contains malformed destination_ip") from exc
    status_value = first_value(raw, "http_status", "status")
    try:
        http_status = int(status_value) if status_value not in (None, "", "-") else None
    except (TypeError, ValueError):
        http_status = None
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "observation_uuid": str(uuid.uuid5(uuid.NAMESPACE_URL, f"argent-sentinel:{fingerprint}")),
        "occurred_epoch": int(occurred.timestamp()),
        "occurred_at": utc_text(occurred),
        "source_host": clean_optional(first_value(raw, "source_host", "node_id"), 255) or default_source_host,
        "request_id": normalize_request_id(first_value(raw, "request_id", "requestid", "nginx_request_id")),
        "source_ip": source_ip,
        "source_port": normalize_port(first_value(raw, "source_port", "remote_port", "client_port")),
        "destination_ip": destination_ip,
        "destination_port": normalize_port(first_value(raw, "destination_port", "server_port", "local_port")),
        "transport_protocol": (clean_optional(first_value(raw, "transport_protocol", "transport"), 16) or "TCP").upper(),
        "application_protocol": clean_optional(first_value(raw, "application_protocol", "server_protocol", "protocol"), 64),
        "tls_protocol": clean_optional(first_value(raw, "tls_protocol", "ssl_protocol"), 64),
        "host": clean_optional(first_value(raw, "host", "http_host"), 255),
        "server_name": clean_optional(first_value(raw, "server_name", "vhost"), 255),
        "request_method": clean_optional(first_value(raw, "request_method", "method"), 16),
        "request_uri": clean_optional(first_value(raw, "request_uri", "uri", "request_path"), 2048),
        "http_status": http_status,
        "user_agent": clean_optional(first_value(raw, "user_agent", "http_user_agent"), 512),
        "raw": raw,
    }


def normalize_request_id(value: Any) -> str | None:
    cleaned = clean_optional(value, 128)
    if cleaned is None:
        return None
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:")
    if len(cleaned) < 8 or any(character not in allowed for character in cleaned):
        return None
    return cleaned


def normalize_port(value: Any) -> int | None:
    if value in (None, "", "-"):
        return None
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def normalize_ip_optional(value: Any) -> str | None:
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(value)))
    except ValueError as exc:
        raise CollectorError("Malformed destination_ip") from exc


def clean_protocol(value: Any) -> str | None:
    cleaned = clean_optional(value, 32)
    return cleaned.upper() if cleaned else None


def first_value(raw: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in raw and raw[key] not in (None, "", "-"):
            return raw[key]
    return None


def clean_optional(value: Any, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = str(value).replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:limit] or None


class Collector:
    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.db = StateDB(Path(config["state_db"]))
        self.trusted = [ipaddress.ip_network(str(cidr), strict=False) for cidr in config["trusted_cidrs"]]
        self._enrichment_results: dict[str, dict[str, Any]] = {}
        self._enrichment_errors: dict[str, str] = {}

    def close(self) -> None:
        self.db.close()

    def run(self) -> int:
        imported_files = 0
        for path in self.incoming_files():
            claimed: Path | None = None
            try:
                claimed = self.claim_file(path)
                self.process_file(claimed, original_path=path)
                imported_files += 1
            except Exception as exc:  # continue processing independent batches
                LOG.exception("Rejecting batch %s: %s", path, exc)
                self.reject_file(claimed or path, str(exc))
        self.evaluate_persistent_wordpress_recent()
        self.evaluate_mail_account_slowburn()
        self.evaluate_registration_abuse()
        context_files = self.import_abuse_context_files()
        protection_files = self.import_protection_inventory_files()
        self.publish_effective_protection_state()
        self.run_ban_sync_merge()
        linked = self.db.correlate_network_observations(
            int(self.config["abuse_context"]["fallback_correlation_seconds"])
        )
        self.db.sync_network_cases(self.config["policy"])
        self.retry_pending_incidents()
        LOG.info(
            "Collector run complete: %d event batch files, %d abuse-context files, "
            "%d protection inventories, %d tuple links",
            imported_files, context_files, protection_files, linked,
        )
        return imported_files

    def incoming_files(self) -> list[Path]:
        paths: set[Path] = set()
        for pattern in self.config["incoming_globs"]:
            for value in glob.glob(str(pattern)):
                path = Path(value)
                if path.name.startswith(".") or path.suffix.lower() != ".json":
                    continue
                paths.add(path)
        return sorted(paths, key=lambda item: str(item))

    def abuse_context_files(self) -> list[Path]:
        if not self.config["abuse_context"].get("enabled"):
            return []
        paths: set[Path] = set()
        for pattern in self.config["abuse_context"].get("incoming_globs", []):
            for value in glob.glob(str(pattern)):
                path = Path(value)
                if path.name.startswith(".") or path.suffix.lower() not in {".json", ".jsonl", ".ndjson"}:
                    continue
                paths.add(path)
        return sorted(paths, key=lambda item: str(item))

    def import_abuse_context_files(self) -> int:
        imported_files = 0
        for original in self.abuse_context_files():
            claimed: Path | None = None
            try:
                claimed = self.claim_context_file(original)
                self.process_abuse_context_file(claimed, original)
                imported_files += 1
            except Exception as exc:
                LOG.exception("Rejecting abuse-context file %s: %s", original, exc)
                self.reject_context_file(claimed or original, str(exc))
        return imported_files

    def protection_inventory_files(self) -> list[Path]:
        paths: set[Path] = set()
        for pattern in self.config["protection_inventory"].get(
            "incoming_globs", []
        ):
            for value in glob.glob(str(pattern)):
                path = Path(value)
                if path.name.startswith(".") or path.suffix.lower() != ".json":
                    continue
                paths.add(path)
        return sorted(paths, key=lambda item: str(item))

    def import_protection_inventory_files(self) -> int:
        imported = 0
        for original in self.protection_inventory_files():
            claimed: Path | None = None
            try:
                claimed = self.claim_protection_inventory_file(original)
                self.process_protection_inventory_file(claimed, original)
                imported += 1
            except Exception as exc:
                LOG.exception(
                    "Rejecting protection inventory %s: %s",
                    original,
                    exc,
                )
                self.reject_protection_inventory_file(
                    claimed or original,
                    str(exc),
                )
        return imported

    def claim_protection_inventory_file(self, path: Path) -> Path:
        initial = path.lstat()
        maximum = int(self.config["protection_inventory"]["max_file_bytes"])
        if path.is_symlink() or not path.is_file():
            raise CollectorError(
                "Protection inventory input must be a regular, non-symlink file"
            )
        if initial.st_size <= 0 or initial.st_size > maximum:
            raise CollectorError("Protection inventory size is outside limits")
        processing = Path(
            self.config["protection_inventory"]["processing_dir"]
        )
        processing.mkdir(parents=True, exist_ok=True, mode=0o750)
        claimed = processing / f"{uuid.uuid4()}-{path.name}"
        self.move_regular_file(path, claimed, initial)
        if os.geteuid() == 0:
            os.chown(claimed, 0, 0)
        os.chmod(claimed, 0o400)
        return claimed

    def process_protection_inventory_file(
        self,
        path: Path,
        original_path: Path,
    ) -> None:
        data = path.read_bytes()
        maximum = int(self.config["protection_inventory"]["max_file_bytes"])
        if not data or len(data) > maximum:
            raise CollectorError("Protection inventory size is outside limits")
        digest = hashlib.sha256(data).hexdigest()
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CollectorError(
                f"Protection inventory JSON is invalid: {exc}"
            ) from exc
        inventory = normalize_protection_inventory(raw)
        source_parts = original_path.parts
        if "remote" in source_parts:
            index = source_parts.index("remote")
            if len(source_parts) > index + 1:
                expected_node = source_parts[index + 1]
                if expected_node != inventory["node_id"]:
                    raise CollectorError(
                        "Protection inventory node_id does not match its remote drop path"
                    )
        self.db.import_protection_inventory(
            inventory,
            digest,
            original_path,
        )
        archive = self.archive_protection_inventory_file(
            path,
            original_path.name,
            inventory["inventory_uuid"],
        )
        self.db.set_protection_inventory_archive_path(
            inventory["inventory_uuid"],
            archive,
        )
        LOG.info(
            "Imported local-address protection inventory from %s: %s %s",
            inventory["node_id"],
            inventory["effective_mode"],
            ",".join(inventory["effective_cidrs"]) or "none",
        )

    def archive_protection_inventory_file(
        self,
        path: Path,
        original_name: str,
        inventory_uuid: str,
    ) -> Path:
        now = utc_now()
        destination = (
            Path(self.config["protection_inventory"]["archive_dir"])
            / f"{now:%Y}"
            / f"{now:%m}"
            / f"{now:%d}"
        )
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        final = destination / Path(original_name).name
        if final.exists():
            final = destination / (
                f"{Path(original_name).stem}-{inventory_uuid}"
                f"{Path(original_name).suffix}"
            )
        self.move_regular_file(path, final)
        os.chmod(final, 0o640)
        return final

    def reject_protection_inventory_file(self, path: Path, error: str) -> None:
        if not path.exists() or path.is_symlink():
            return
        destination = (
            Path(self.config["protection_inventory"]["rejected_dir"])
            / f"{utc_now():%Y-%m-%d}"
        )
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        final = destination / path.name
        if final.exists():
            final = destination / f"{path.stem}-{uuid.uuid4()}{path.suffix}"
        self.move_regular_file(path, final)
        os.chmod(final, 0o640)
        final.with_suffix(final.suffix + ".error.txt").write_text(
            clean_optional(error, 2000) or "Unknown error",
            encoding="utf-8",
        )

    def publish_effective_protection_state(self) -> dict[str, Any]:
        policy = self.config["protection_inventory"]
        now = utc_now()
        now_epoch = int(now.timestamp())
        active_age = int(policy["active_max_age_seconds"])
        grace_age = int(policy["stale_grace_seconds"])
        static = [
            str(ipaddress.ip_network(str(value), strict=False))
            for value in self.config["enforcement_protection"]["protected_cidrs"]
        ]
        dynamic: list[str] = []
        sources: dict[str, list[str]] = {}
        nodes: list[dict[str, Any]] = []
        for row in self.db.protection_inventories():
            age = max(0, now_epoch - int(row["generated_epoch"]))
            freshness = (
                "active"
                if age <= active_age
                else "stale-grace"
                if age <= grace_age
                else "expired"
            )
            try:
                cidrs = json.loads(row["effective_cidrs_json"])
                addresses = json.loads(row["addresses_json"])
                interfaces = json.loads(row["interfaces_json"])
                virtualization = json.loads(row["virtualization_json"])
                recommendation = json.loads(row["recommendation_json"])
            except json.JSONDecodeError:
                cidrs, addresses, interfaces = [], [], []
                virtualization, recommendation = {}, {}
            if freshness != "expired" and bool(row["enabled"]):
                for value in cidrs:
                    normalized = str(
                        ipaddress.ip_network(str(value), strict=False)
                    )
                    if normalized not in dynamic:
                        dynamic.append(normalized)
                    sources.setdefault(normalized, []).append(str(row["node_id"]))
            nodes.append(
                {
                    "node_id": row["node_id"],
                    "generated_at": row["generated_at"],
                    "received_at": row["received_at"],
                    "age_seconds": age,
                    "freshness": freshness,
                    "enabled": bool(row["enabled"]),
                    "configured_mode": row["configured_mode"],
                    "effective_mode": row["effective_mode"],
                    "operator_confirmed": bool(row["operator_confirmed"]),
                    "selection_source": row["selection_source"],
                    "status": row["status"],
                    "effective_cidrs": cidrs,
                    "addresses": addresses,
                    "configured_interfaces": interfaces,
                    "virtualization": virtualization,
                    "recommendation": recommendation,
                }
            )
        payload = {
            "schema_version": 1,
            "generated_at": utc_text(now),
            "generated_epoch": now_epoch,
            "active_max_age_seconds": active_age,
            "stale_grace_seconds": grace_age,
            "static_cidrs": sorted(set(static)),
            "dynamic_cidrs": sorted(set(dynamic)),
            "effective_cidrs": sorted(set(static + dynamic)),
            "dynamic_sources": {
                key: sorted(set(value)) for key, value in sorted(sources.items())
            },
            "nodes": nodes,
        }
        atomic_write_json(protection_state_path(self.config), payload, 0o600)
        return payload

    def ban_sync_config(self) -> dict[str, Any]:
        """Collector config with the resolved dynamic protection state path."""
        merged = dict(self.config)
        protection = dict(merged.get("enforcement_protection") or {})
        protection["dynamic_state_file"] = str(protection_state_path(self.config))
        merged["enforcement_protection"] = protection
        return merged

    def run_ban_sync_merge(self, force: bool = False) -> dict[str, Any]:
        """Build the cross-node effective ban set.  Never fails the run."""
        if not (self.config.get("ban_sync") or {}).get("enabled"):
            return {"status": "disabled"}
        try:
            result = ban_sync.run_central_merge(self.ban_sync_config(), log=LOG, force=force)
            ban_sync.publish_status(self.config)
        except (ban_sync.BanSyncError, sqlite3.Error, OSError, ValueError) as exc:
            LOG.exception("Ban-sync merge failed: %s", exc)
            return {"status": "error", "error": str(exc)}
        if result.get("status") not in {"not-due", "disabled"}:
            LOG.info("Ban-sync merge: %s", json.dumps(result, sort_keys=True))
        return result

    def claim_context_file(self, path: Path) -> Path:
        initial = path.lstat()
        if path.is_symlink() or not path.is_file():
            raise CollectorError("Abuse-context input must be a regular, non-symlink file")
        if initial.st_size <= 0 or initial.st_size > int(self.config["abuse_context"]["max_file_bytes"]):
            raise CollectorError("Abuse-context file size is outside configured limits")
        processing = Path(self.config["abuse_context"]["processing_dir"])
        processing.mkdir(parents=True, exist_ok=True, mode=0o750)
        claimed = processing / f"{uuid.uuid4()}-{path.name}"
        self.move_regular_file(path, claimed, initial)
        if os.geteuid() == 0:
            os.chown(claimed, 0, 0)
        os.chmod(claimed, 0o400)
        return claimed

    def process_abuse_context_file(self, path: Path, original_path: Path) -> None:
        data = path.read_bytes()
        if not data or len(data) > int(self.config["abuse_context"]["max_file_bytes"]):
            raise CollectorError("Abuse-context file size is outside configured limits")
        digest = hashlib.sha256(data).hexdigest()
        raw_items: list[Any] = []
        stripped = data.lstrip()
        if stripped.startswith(b"["):
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CollectorError(f"Abuse-context JSON is invalid: {exc}") from exc
            if not isinstance(parsed, list):
                raise CollectorError("Abuse-context JSON root must be an array")
            raw_items = parsed
        else:
            for number, line in enumerate(data.splitlines(), 1):
                if not line.strip():
                    continue
                if len(line) > int(self.config["abuse_context"]["max_line_bytes"]):
                    raise CollectorError(f"Abuse-context line {number} exceeds max_line_bytes")
                try:
                    raw_items.append(json.loads(line.decode("utf-8")))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CollectorError(f"Abuse-context line {number} is invalid JSON: {exc}") from exc
        source_host = str(self.config["node"]["id"])
        observations = [normalize_network_observation(item, source_host) for item in raw_items]
        file_uuid = str(uuid.uuid4())
        imported = self.db.import_observations(
            file_uuid, digest, source_host, original_path, observations
        )
        web_events = self.db.materialize_web_probe_events(
            file_uuid, source_host, observations, self.config["web_policy"]
        )
        if web_events:
            self.evaluate_new_events(web_events)
        archive = self.archive_context_file(path, original_path.name, file_uuid)
        self.db.set_observation_archive_path(file_uuid, archive)
        LOG.info("Imported abuse-context file %s: %d observations, %d web events", original_path, imported, len(web_events))

    def archive_context_file(self, path: Path, original_name: str, file_uuid: str) -> Path:
        now = utc_now()
        destination = Path(self.config["abuse_context"]["archive_dir"]) / f"{now:%Y}" / f"{now:%m}" / f"{now:%d}"
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        final = destination / Path(original_name).name
        if final.exists():
            final = destination / f"{Path(original_name).stem}-{file_uuid}{Path(original_name).suffix}"
        self.move_regular_file(path, final)
        os.chmod(final, 0o640)
        return final

    def reject_context_file(self, path: Path, error: str) -> None:
        if not path.exists() or path.is_symlink():
            return
        destination = Path(self.config["abuse_context"]["rejected_dir"]) / f"{utc_now():%Y-%m-%d}"
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        final = destination / path.name
        if final.exists():
            final = destination / f"{path.stem}-{uuid.uuid4()}{path.suffix}"
        self.move_regular_file(path, final)
        os.chmod(final, 0o640)
        final.with_suffix(final.suffix + ".error.txt").write_text(
            clean_optional(error, 2000) or "Unknown error", encoding="utf-8"
        )

    def claim_file(self, path: Path) -> Path:
        try:
            initial = path.lstat()
        except FileNotFoundError as exc:
            raise CollectorError("Incoming batch disappeared before it could be claimed") from exc
        if path.is_symlink() or not path.is_file():
            raise CollectorError("Incoming batch must be a regular, non-symlink file")
        processing = Path(self.config["processing_dir"])
        processing.mkdir(parents=True, exist_ok=True, mode=0o750)
        claimed = processing / f"{uuid.uuid4()}-{path.name}"
        copied = self.move_regular_file(path, claimed, initial)
        moved = claimed.lstat()
        if not stat_is_regular(moved.st_mode):
            raise CollectorError("Claimed batch is not a regular file")
        if copied:
            if moved.st_size != initial.st_size:
                raise CollectorError("Cross-filesystem claim changed the batch size")
        elif moved.st_dev != initial.st_dev or moved.st_ino != initial.st_ino:
            raise CollectorError("Incoming batch changed filesystem identity while being claimed")
        if os.geteuid() == 0:
            os.chown(claimed, 0, 0)
        os.chmod(claimed, 0o400)
        return claimed

    def move_regular_file(
        self,
        source: Path,
        destination: Path,
        expected_stat: os.stat_result | None = None,
    ) -> bool:
        """Move a regular file, copying safely when rename crosses filesystems.

        Returns True when a copy-and-unlink fallback was required. The fallback
        writes a hidden temporary file in the destination directory, fsyncs it,
        and atomically publishes it before removing the original.
        """
        expected = expected_stat or source.lstat()
        if not stat_is_regular(expected.st_mode):
            raise CollectorError("Source must be a regular file")
        try:
            os.replace(source, destination)
            return False
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise

        temporary = destination.parent / f".{destination.name}.{uuid.uuid4()}.tmp"
        source_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        destination_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        source_fd = os.open(source, source_flags)
        destination_fd: int | None = None
        published = False
        try:
            opened = os.fstat(source_fd)
            if not stat_is_regular(opened.st_mode):
                raise CollectorError("Source changed into a non-regular file")
            if opened.st_dev != expected.st_dev or opened.st_ino != expected.st_ino:
                raise CollectorError("Source changed identity before cross-filesystem copy")

            destination_fd = os.open(temporary, destination_flags, 0o600)
            while True:
                chunk = os.read(source_fd, 1024 * 1024)
                if not chunk:
                    break
                view = memoryview(chunk)
                while view:
                    written = os.write(destination_fd, view)
                    if written <= 0:
                        raise CollectorError("Short write during cross-filesystem copy")
                    view = view[written:]
            os.fsync(destination_fd)

            after = os.fstat(source_fd)
            if (
                after.st_size != opened.st_size
                or after.st_mtime_ns != opened.st_mtime_ns
                or after.st_ctime_ns != opened.st_ctime_ns
            ):
                raise CollectorError("Source changed while being copied")

            current = source.lstat()
            if current.st_dev != expected.st_dev or current.st_ino != expected.st_ino:
                raise CollectorError("Source path changed before cross-filesystem publish")

            os.replace(temporary, destination)
            published = True
            self.fsync_directory(destination.parent)
            source.unlink()
            self.fsync_directory(source.parent)
            return True
        finally:
            if destination_fd is not None:
                os.close(destination_fd)
            os.close(source_fd)
            if not published:
                with contextlib.suppress(FileNotFoundError):
                    temporary.unlink()

    @staticmethod
    def fsync_directory(path: Path) -> None:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_DIRECTORY", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError:
            return
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def read_claimed_file(self, path: Path) -> bytes:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            stat_result = os.fstat(fd)
            if not stat_is_regular(stat_result.st_mode):
                raise CollectorError("Claimed batch is not a regular file")
            if stat_result.st_size <= 0 or stat_result.st_size > int(self.config["max_batch_bytes"]):
                raise CollectorError("Incoming batch size is outside configured limits")
            chunks: list[bytes] = []
            remaining = stat_result.st_size
            while remaining > 0:
                chunk = os.read(fd, min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) != stat_result.st_size:
                raise CollectorError("Incoming batch changed while being read")
            return data
        finally:
            os.close(fd)

    def process_file(self, path: Path, original_path: Path) -> None:
        data = self.read_claimed_file(path)
        digest = hashlib.sha256(data).hexdigest()
        try:
            raw = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CollectorError(f"Batch is not valid UTF-8 JSON: {exc}") from exc
        batch, events = normalize_batch(raw)
        self.check_wordpress_drop_site(batch, original_path)
        if self.db.batch_exists(batch["batch_uuid"]):
            archive = self.archive_file(path, original_path.name, batch["batch_uuid"], duplicate=True)
            LOG.info("Archived duplicate batch %s as %s", batch["batch_uuid"], archive)
            return
        imported = self.db.import_batch(batch, digest, original_path, events)
        archive = self.archive_file(path, original_path.name, batch["batch_uuid"], duplicate=False)
        self.db.set_archive_path(batch["batch_uuid"], archive)
        LOG.info(
            "Imported batch %s: %d new of %d events",
            batch["batch_uuid"], len(imported), len(events),
        )
        self.evaluate_new_events(imported)

    def check_wordpress_drop_site(self, batch: Mapping[str, Any], original_path: Path) -> None:
        """Compare drop/wordpress/<dir>/ with batch source.site_id (no allowlist)."""
        source = batch["source"]
        if source.get("service") != "wordpress":
            return
        directory_site = wordpress_drop_site(original_path)
        if directory_site is None or directory_site == source["site_id"]:
            return
        mode = str(self.config.get("wordpress_drop", {}).get("site_mismatch", "warn"))
        message = (
            f"WordPress batch site_id {source['site_id']!r} does not match its "
            f"drop directory {directory_site!r}"
        )
        if mode == "reject":
            raise CollectorError(message)
        LOG.warning("%s; importing under batch site_id", message)

    def archive_file(self, path: Path, original_name: str, batch_uuid: str, duplicate: bool) -> Path:
        now = utc_now()
        destination = Path(self.config["archive_dir"]) / f"{now:%Y}" / f"{now:%m}" / f"{now:%d}"
        if duplicate:
            destination /= "duplicates"
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        safe_name = Path(original_name).name
        final = destination / safe_name
        if final.exists():
            original = Path(safe_name)
            final = destination / f"{original.stem}-{batch_uuid}{original.suffix}"
        self.move_regular_file(path, final)
        if os.geteuid() == 0:
            os.chown(final, 0, 0)
        os.chmod(final, 0o640)
        return final

    def reject_file(self, path: Path, error: str) -> None:
        if not path.exists() or path.is_symlink():
            return
        destination = Path(self.config["rejected_dir"]) / f"{utc_now():%Y-%m-%d}"
        destination.mkdir(parents=True, exist_ok=True, mode=0o750)
        final = destination / path.name
        if final.exists():
            final = destination / f"{path.stem}-{uuid.uuid4()}{path.suffix}"
        self.move_regular_file(path, final)
        os.chmod(final, 0o640)
        error_path = final.with_suffix(final.suffix + ".error.txt")
        error_path.write_text(clean_optional(error, 2000) or "Unknown error", encoding="utf-8")
        os.chmod(error_path, 0o640)

    def evaluate_persistent_wordpress_recent(
        self,
        now_epoch: int | None = None,
    ) -> int:
        policy = self.config.get("persistent_wordpress_policy", {})
        if not policy.get("enabled"):
            return 0
        end_epoch = int(
            now_epoch if now_epoch is not None else utc_now().timestamp()
        )
        start_epoch = end_epoch - int(policy["window_seconds"])
        changed_incidents: set[str] = set()
        report_enabled = bool(policy.get("abuse_reporting_enabled"))
        report_status = "pending" if report_enabled else "suppressed"
        report_detail = None if report_enabled else (
            'Persistent WordPress policy reporting disabled pending production review'
        )
        for source in self.db.persistent_wordpress_sources(
            start_epoch,
            end_epoch,
        ):
            source_ip = str(source["source_ip"])
            site_id = str(source["site_id"])
            try:
                if self.trusted_ip(source_ip):
                    continue
            except ValueError:
                continue
            rows = self.db.persistent_login_failures(
                source_ip,
                site_id,
                start_epoch,
                end_epoch,
            )
            candidate = self.qualify_persistent_wordpress(rows)
            if candidate is None:
                continue
            rule_id, evidence = candidate
            prior = self.db.recent_incident(source_ip, rule_id, site_id)
            prior_count = int(prior["event_count"]) if prior is not None else -1
            incident_uuid = self.db.create_or_merge_incident(
                source_ip,
                rule_id,
                evidence,
                int(policy["incident_merge_seconds"]),
                site_id=site_id,
                initial_report_status=report_status,
                initial_report_detail=report_detail,
            )
            incident = self.db.incident(incident_uuid)
            if prior is None or int(incident["event_count"]) != prior_count:
                changed_incidents.add(incident_uuid)
                LOG.warning(
                    "Persistent WordPress authentication incident %s: "
                    "site=%s ip=%s rule=%s events=%d accounts=%d",
                    incident_uuid,
                    site_id,
                    source_ip,
                    rule_id,
                    int(incident["event_count"]),
                    int(incident["distinct_accounts"]),
                )
        return len(changed_incidents)
    def protected_mail_accounts(self) -> dict[str, str]:
        """Return {account key or bare 64-hex token: label} for protected mailboxes.

        Sources: precomputed ``protected_account_tokens`` (preferred; nothing
        sensitive in collector.json) and an optional root-only
        ``protected_accounts_file`` of plaintext mailbox names hashed here with the
        agent privacy key in the same ``mail`` HMAC domain as ingest. Plaintext
        names are never stored, logged, or exported.
        """
        policy = self.config.get("mail_account_policy", {})
        result = normalize_protected_mail_tokens(policy.get("protected_account_tokens", []))
        file_value = str(policy.get("protected_accounts_file", "") or "").strip()
        if not file_value:
            return result
        path = Path(file_value)
        try:
            info = path.stat()
        except FileNotFoundError:
            LOG.error("Mail protected_accounts_file is missing: %s", path)
            return result
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            LOG.error(
                "Ignoring mail protected_accounts_file %s: must be a regular file "
                "not readable by group/other (chmod 0600)", path,
            )
            return result
        try:
            secret = Path(str(policy["privacy_key_file"])).read_bytes()
        except OSError as exc:
            LOG.error("Cannot read mail privacy key for protected accounts: %s", exc)
            return result
        if len(secret) < 32:
            LOG.error("Mail privacy key must contain at least 32 bytes")
            return result
        node_id = str(self.config["node"]["id"])
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            account, _, label = text.partition(" ")
            try:
                label = validate_mail_label(label.strip() or "protected", f"{path}:{number}")
            except CollectorError as exc:
                LOG.error("%s", exc)
                continue
            token = mail_privacy_token(secret, node_id, account)
            result[f"mail-{node_id}:account:{token}"] = label
        return result

    @staticmethod
    def _mail_protected_label(account_key: str, protected: Mapping[str, str]) -> str | None:
        if account_key in protected:
            return protected[account_key]
        return protected.get(account_key.rpartition(":account:")[2])

    def mail_prefix_proposals(
        self,
        per_ip: Mapping[str, Sequence[Any]],
        minimum_ips: int | None = None,
    ) -> list[dict[str, Any]]:
        """Review-only bounded prefix aggregation for one campaign."""
        mail_policy = self.config["mail_account_policy"]
        policy = self.config["policy"]
        minimum = int(
            minimum_ips if minimum_ips is not None else mail_policy["campaign_prefix_min_ips"]
        )
        return bounded_prefix_proposals(
            per_ip,
            minimum,
            int(policy["network_block_min_ipv4_prefix_length"]),
            int(policy["network_block_min_ipv6_prefix_length"]),
        )

    def mail_asn_summary(self, source_ips: Sequence[str]) -> list[dict[str, Any]]:
        """Review-only ASN grouping from locally cached enrichment (no lookups)."""
        return asn_groups(source_ips, self.db.cached_asns(source_ips))

    def evaluate_mail_account_slowburn(self, now_epoch: int | None = None) -> int:
        """Mail policy: account-keyed slow-burn plus source-IP account probes.

        **Known-account slow-burn** (rules ``mail-account-slow-burn`` /
        ``mail-protected-account-slow-burn``): groups ``mail_auth_failed``
        events whose ``account_exists`` is true *or unknown* by HMAC
        target-account token across all source IPs. When one account has at
        least ``failure_threshold`` failures from at least
        ``distinct_source_ips`` distinct sources inside ``window_seconds``,
        every participating source IP with at least ``min_failures_per_ip``
        failures on that account gets its own per-IP incident (and therefore
        its own per-IP CrowdSec decision). Unknown existence keeps exactly the
        pre-0.5.7.0 behaviour.

        **Account probe** (rule ``mail-account-probe``): events whose
        ``account_exists`` is false are grouped by *source IP*. A source that
        failed against at least ``probe_distinct_accounts`` distinct
        nonexistent accounts with at least ``probe_failure_threshold``
        failures inside ``probe_window_seconds`` gets a per-IP incident;
        CrowdSec is separately gated by ``probe_crowdsec_enforcement``.

        Prefix and ASN aggregation is recorded only as review-only proposals.
        """
        policy = self.config.get("mail_account_policy", {})
        if not policy.get("enabled"):
            return 0
        end_epoch = int(now_epoch if now_epoch is not None else utc_now().timestamp())
        window = int(policy["window_seconds"])
        probe_window = int(policy["probe_window_seconds"])
        start_epoch = end_epoch - window
        probe_start_epoch = end_epoch - probe_window
        protected = self.protected_mail_accounts()
        report_enabled = bool(policy.get("abuse_reporting_enabled"))
        report_status = "pending" if report_enabled else "suppressed"
        report_detail = None if report_enabled else (
            "Mail account slow-burn reporting disabled pending production review"
        )
        accounts: dict[tuple[str, str], dict[str, list[sqlite3.Row]]] = {}
        account_known: dict[tuple[str, str], bool] = {}
        probes: dict[tuple[str, str], list[sqlite3.Row]] = {}
        known_by_ip: dict[tuple[str, str], int] = {}
        for row in self.db.mail_account_failures(min(start_epoch, probe_start_epoch), end_epoch):
            source_ip = str(row["source_ip"])
            try:
                if self.trusted_ip(source_ip):
                    continue
            except ValueError:
                continue
            site_id = str(row["site_id"])
            epoch = int(row["occurred_epoch"])
            exists = mail_event_exists(row)
            if exists is False:
                if epoch >= probe_start_epoch:
                    probes.setdefault((site_id, source_ip), []).append(row)
                continue
            if exists is True and epoch >= probe_start_epoch:
                known_by_ip[(site_id, source_ip)] = known_by_ip.get((site_id, source_ip), 0) + 1
            if epoch < start_epoch:
                continue
            key = (site_id, str(row["account_key"]))
            accounts.setdefault(key, {}).setdefault(source_ip, []).append(row)
            if exists is True:
                account_known[key] = True

        changed: set[str] = set()
        review_ips = int(policy["campaign_review_distinct_ips"])
        sample_limit = int(policy["max_campaign_sample_ips"])
        for (site_id, account_key), per_ip in accounts.items():
            label = self._mail_protected_label(account_key, protected)
            is_protected = label is not None
            threshold = int(policy["protected_failure_threshold" if is_protected else "failure_threshold"])
            distinct_required = int(
                policy["protected_distinct_source_ips" if is_protected else "distinct_source_ips"]
            )
            failures = sum(len(rows) for rows in per_ip.values())
            qualifies = failures >= threshold and len(per_ip) >= distinct_required
            if not (qualifies or is_protected or len(per_ip) >= review_ips):
                continue
            campaign_id = mail_campaign_id(account_key)
            rule_id = MAIL_RULES[1] if is_protected else MAIL_RULES[0]
            kind = "known" if account_known.get((site_id, account_key)) else "unresolved"
            enforced = 0
            if qualifies:
                for source_ip, evidence in sorted(per_ip.items()):
                    if len(evidence) < int(policy["min_failures_per_ip"]):
                        continue
                    self._mail_incident(
                        source_ip, rule_id, evidence, site_id, report_status, report_detail, changed,
                        "Mail account slow-burn incident %s: site=%s campaign=%s kind=%s%s ip=%s "
                        "events=%d campaign_failures=%d campaign_ips=%d enforcement=%s",
                        lambda incident, uuid_, ip=source_ip: (
                            uuid_, site_id, campaign_id, kind,
                            f" protected={label}" if is_protected else "",
                            ip, int(incident["event_count"]), failures, len(per_ip),
                            "on" if policy.get("crowdsec_enforcement") else "dry-run",
                        ),
                        int(policy["incident_merge_seconds"]),
                    )
                    enforced += 1
            all_rows = [row for rows in per_ip.values() for row in rows]
            self.db.upsert_mail_campaign(self._mail_campaign_record(
                site_id=site_id,
                account_key=account_key,
                campaign_id=campaign_id,
                protected=is_protected,
                label=label,
                status="enforcing" if qualifies else "review",
                per_ip=per_ip,
                all_rows=all_rows,
                enforced=enforced,
                threshold=threshold,
                distinct_required=distinct_required,
                window=window,
                sample_limit=sample_limit,
                kind=kind,
                source_ip=None,
                distinct_accounts=1,
                known_failures=failures if kind == "known" else 0,
                probe_failures=0,
            ))

        if policy.get("probe_enabled"):
            probe_report_enabled = bool(policy.get("probe_abuse_reporting_enabled"))
            probe_report_status = "pending" if probe_report_enabled else "suppressed"
            probe_report_detail = None if probe_report_enabled else (
                "Mail account-probe reporting disabled (probe_abuse_reporting_enabled is false)"
            )
            distinct_required = int(policy["probe_distinct_accounts"])
            threshold = int(policy["probe_failure_threshold"])
            review_accounts = int(policy["probe_review_distinct_accounts"])
            for (site_id, source_ip), evidence in sorted(probes.items()):
                distinct_accounts = len({str(row["account_key"]) for row in evidence})
                failures = len(evidence)
                qualifies = distinct_accounts >= distinct_required and failures >= threshold
                if not (qualifies or distinct_accounts >= review_accounts):
                    continue
                campaign_key = mail_probe_campaign_key(site_id, source_ip)
                campaign_id = mail_campaign_id(campaign_key)
                known_failures = known_by_ip.get((site_id, source_ip), 0)
                kind = "mixed" if known_failures else "probe"
                enforced = 0
                if qualifies:
                    self._mail_incident(
                        source_ip, MAIL_PROBE_RULE, evidence, site_id,
                        probe_report_status, probe_report_detail, changed,
                        "Mail account-probe incident %s: site=%s campaign=%s kind=%s ip=%s "
                        "events=%d nonexistent_accounts=%d enforcement=%s",
                        lambda incident, uuid_: (
                            uuid_, site_id, campaign_id, kind, source_ip,
                            int(incident["event_count"]), distinct_accounts,
                            "on" if policy.get("probe_crowdsec_enforcement") else "dry-run",
                        ),
                        int(policy["incident_merge_seconds"]),
                    )
                    enforced = 1
                self.db.upsert_mail_campaign(self._mail_campaign_record(
                    site_id=site_id,
                    account_key=campaign_key,
                    campaign_id=campaign_id,
                    protected=False,
                    label=None,
                    status="enforcing" if qualifies else "review",
                    per_ip={source_ip: evidence},
                    all_rows=evidence,
                    enforced=enforced,
                    threshold=threshold,
                    distinct_required=distinct_required,
                    window=probe_window,
                    sample_limit=sample_limit,
                    kind=kind,
                    source_ip=source_ip,
                    distinct_accounts=distinct_accounts,
                    known_failures=known_failures,
                    probe_failures=failures,
                ))
        return len(changed)

    def _mail_incident(
        self,
        source_ip: str,
        rule_id: str,
        evidence: Sequence[sqlite3.Row],
        site_id: str,
        report_status: str,
        report_detail: str | None,
        changed: set[str],
        log_format: str,
        log_args: Any,
        merge_seconds: int,
    ) -> bool:
        prior = self.db.recent_incident(source_ip, rule_id, site_id)
        prior_count = int(prior["event_count"]) if prior is not None else -1
        incident_uuid = self.db.create_or_merge_incident(
            source_ip,
            rule_id,
            evidence,
            merge_seconds,
            site_id=site_id,
            initial_report_status=report_status,
            initial_report_detail=report_detail,
        )
        incident = self.db.incident(incident_uuid)
        if prior is None or int(incident["event_count"]) != prior_count:
            changed.add(incident_uuid)
            LOG.warning(log_format, *log_args(incident, incident_uuid))
            return True
        return False

    def _mail_campaign_record(
        self,
        *,
        site_id: str,
        account_key: str,
        campaign_id: str,
        protected: bool,
        label: str | None,
        status: str,
        per_ip: Mapping[str, Sequence[Any]],
        all_rows: Sequence[sqlite3.Row],
        enforced: int,
        threshold: int,
        distinct_required: int,
        window: int,
        sample_limit: int,
        kind: str,
        source_ip: str | None,
        distinct_accounts: int,
        known_failures: int,
        probe_failures: int,
    ) -> dict[str, Any]:
        first_epoch = min(int(row["occurred_epoch"]) for row in all_rows)
        last_epoch = max(int(row["occurred_epoch"]) for row in all_rows)
        ranked_ips = sorted(per_ip, key=lambda ip: (-len(per_ip[ip]), ip))
        protocols = sorted({str(row["application_protocol"] or "").upper() for row in all_rows} - {""})
        return {
            "site_id": site_id,
            "account_key": account_key,
            "campaign_id": campaign_id,
            "protected": 1 if protected else 0,
            "protected_label": label,
            "status": status,
            "failures": len(all_rows),
            "distinct_source_ips": len(per_ip),
            "enforced_source_ips": enforced,
            "failure_threshold": threshold,
            "distinct_ip_threshold": distinct_required,
            "window_seconds": window,
            "first_seen_epoch": first_epoch,
            "last_seen_epoch": last_epoch,
            "first_seen": epoch_text(first_epoch),
            "last_seen": epoch_text(last_epoch),
            "protocols": ",".join(protocols) or None,
            "sample_source_ips_json": json.dumps(ranked_ips[:sample_limit]),
            "prefix_proposals_json": json.dumps(self.mail_prefix_proposals(per_ip), sort_keys=True),
            "asn_summary_json": json.dumps(self.mail_asn_summary(list(per_ip)), sort_keys=True),
            "campaign_kind": kind,
            "source_ip": source_ip,
            "distinct_accounts": distinct_accounts,
            "known_failures": known_failures,
            "probe_failures": probe_failures,
            "updated_at": utc_text(),
        }

    def registration_abuse_window(
        self,
        now_epoch: int | None = None,
    ) -> dict[str, list[tuple[sqlite3.Row, dict[str, Any]]]]:
        """Untrusted-source registration_abuse rows in the policy window, by IP."""
        policy = self.config["registration_abuse_policy"]
        end_epoch = int(now_epoch if now_epoch is not None else utc_now().timestamp())
        start_epoch = end_epoch - int(policy["window_seconds"])
        by_ip: dict[str, list[tuple[sqlite3.Row, dict[str, Any]]]] = {}
        for row in self.db.registration_abuse_events(start_epoch, end_epoch):
            source_ip = str(row["source_ip"])
            try:
                if self.trusted_ip(source_ip):
                    continue
            except ValueError:
                continue
            by_ip.setdefault(source_ip, []).append(
                (row, registration_evidence(row["metadata_json"]))
            )
        return by_ip

    def registration_qualifies(self, row: sqlite3.Row, evidence: Mapping[str, Any]) -> bool:
        policy = self.config["registration_abuse_policy"]
        return (
            str(row["outcome"]) == "denied"
            and float(evidence["score"]) >= float(policy["min_score"])
            and evidence["confidence"] in policy["accepted_confidences"]
        )

    def qualify_registration_abuse(
        self,
        rows: Sequence[tuple[sqlite3.Row, Mapping[str, Any]]],
    ) -> tuple[str, list[sqlite3.Row]] | None:
        """Per-source-IP registration-abuse decision across all WordPress sites.

        Only ``denied`` events whose Access Guard score and confidence pass the
        policy qualify. ``observed`` events are reputation context only.
        """
        policy = self.config["registration_abuse_policy"]
        qualifying = [row for row, evidence in rows if self.registration_qualifies(row, evidence)]
        if not qualifying:
            return None
        high = [
            row for row, evidence in rows
            if self.registration_qualifies(row, evidence)
            and evidence["confidence"] == "high"
            and float(evidence["score"]) >= float(policy["high_confidence_score"])
        ]
        if len(high) >= int(policy["high_confidence_event_threshold"]):
            return REGISTRATION_RULES[1], qualifying
        sites = {str(row["site_id"]) for row in qualifying}
        if (
            len(qualifying) >= int(policy["event_threshold"])
            or len(sites) >= int(policy["cross_site_distinct_sites"])
        ):
            return REGISTRATION_RULES[0], qualifying
        return None

    def evaluate_registration_abuse(self, now_epoch: int | None = None) -> int:
        """Turn Access Guard ``registration_abuse`` evidence into per-IP incidents.

        Site agnostic: events from every WordPress site in the window are
        grouped by source IP. Incidents are cross-site (``site_id`` NULL) and
        flow through the normal decision path, where ``apply_decision`` keeps
        them dry-run unless ``crowdsec_enforcement`` is true. Fail2ban remains
        the first layer; this policy never touches login rules.
        """
        policy = self.config.get("registration_abuse_policy", {})
        if not policy.get("enabled"):
            return 0
        report_enabled = bool(policy.get("abuse_reporting_enabled"))
        report_status = "pending" if report_enabled else "suppressed"
        report_detail = None if report_enabled else (
            "Registration-abuse reporting disabled pending production review"
        )
        changed: set[str] = set()
        for source_ip, rows in sorted(self.registration_abuse_window(now_epoch).items()):
            candidate = self.qualify_registration_abuse(rows)
            if candidate is None:
                continue
            rule_id, evidence = candidate
            prior = self.db.recent_incident(source_ip, rule_id)
            prior_count = int(prior["event_count"]) if prior is not None else -1
            incident_uuid = self.db.create_or_merge_incident(
                source_ip,
                rule_id,
                evidence,
                int(policy["incident_merge_seconds"]),
                initial_report_status=report_status,
                initial_report_detail=report_detail,
            )
            incident = self.db.incident(incident_uuid)
            if prior is None or int(incident["event_count"]) != prior_count:
                changed.add(incident_uuid)
                LOG.warning(
                    "Registration abuse incident %s: ip=%s rule=%s events=%d sites=%d enforcement=%s",
                    incident_uuid,
                    source_ip,
                    rule_id,
                    int(incident["event_count"]),
                    int(incident["site_count"]),
                    "on" if policy.get("crowdsec_enforcement") else "dry-run",
                )
        return len(changed)

    def registration_abuse_campaigns(self, now_epoch: int | None = None) -> list[dict[str, Any]]:
        """Review-only grouping by Access Guard fingerprint signature.

        Never creates incidents or decisions; prefix and ASN groups are
        proposals for an operator, not automatic range or ASN bans.
        """
        policy = self.config.get("registration_abuse_policy", {})
        if not policy.get("enabled"):
            return []
        return summarize_registration_campaigns(
            self.registration_abuse_window(now_epoch),
            policy,
            int(self.config["policy"]["network_block_min_ipv4_prefix_length"]),
            int(self.config["policy"]["network_block_min_ipv6_prefix_length"]),
            self.db.cached_asns,
        )

    def evaluate_new_events(self, events: Sequence[Mapping[str, Any]]) -> None:
        wordpress_events = [
            event for event in events
            if event.get("event_type") == "login_failed"
            and event.get("outcome") == "denied"
            and event.get("source_ip")
        ]
        by_ip: dict[str, list[Mapping[str, Any]]] = {}
        for event in wordpress_events:
            by_ip.setdefault(str(event["source_ip"]), []).append(event)
        window = int(self.config["policy"]["window_seconds"])
        for source_ip, new_rows in by_ip.items():
            earliest = min(int(item["occurred_epoch"]) for item in new_rows) - window
            latest = max(int(item["occurred_epoch"]) for item in new_rows) + window
            rows = self.db.login_failures(source_ip, earliest, latest)
            for rule_id, evidence in self.find_candidates(rows):
                incident_uuid = self.db.create_or_merge_incident(
                    source_ip,
                    rule_id,
                    evidence,
                    int(self.config["policy"]["incident_merge_seconds"]),
                )
                LOG.warning(
                    "WordPress authentication incident %s: ip=%s rule=%s events=%d accounts=%d",
                    incident_uuid,
                    source_ip,
                    rule_id,
                    len(evidence),
                    len({row["account_key"] for row in evidence if row["account_key"]}),
                )

        if self.config.get("web_policy", {}).get("enabled"):
            web_events = [
                event for event in events
                if event.get("event_type") == "web_probe"
                and event.get("outcome") == "denied"
                and event.get("source_ip")
            ]
            web_by_ip: dict[str, list[Mapping[str, Any]]] = {}
            for event in web_events:
                web_by_ip.setdefault(str(event["source_ip"]), []).append(event)
            web_policy = self.config["web_policy"]
            web_window = int(web_policy["window_seconds"])
            for source_ip, new_rows in web_by_ip.items():
                earliest = min(int(item["occurred_epoch"]) for item in new_rows) - web_window
                latest = max(int(item["occurred_epoch"]) for item in new_rows) + web_window
                rows = self.db.web_probe_events(source_ip, earliest, latest)
                for candidate in self.find_web_probe_candidates(rows):
                    incident_uuid = self.db.create_or_merge_incident(
                        source_ip,
                        "nginx-hostile-web-probing",
                        candidate,
                        int(web_policy["incident_merge_seconds"]),
                    )
                    LOG.warning(
                        "Nginx hostile probing incident %s: ip=%s events=%d targets=%d",
                        incident_uuid, source_ip, len(candidate),
                        len({row["request_path"] for row in candidate if row["request_path"]}),
                    )

        if not self.config.get("sshd_policy", {}).get("enabled"):
            return
        ssh_events = [
            event for event in events
            if event.get("event_type") == "ssh_auth_failed"
            and event.get("outcome") == "denied"
            and event.get("source_ip")
        ]
        ssh_by_ip: dict[str, list[Mapping[str, Any]]] = {}
        for event in ssh_events:
            ssh_by_ip.setdefault(str(event["source_ip"]), []).append(event)
        ssh_policy = self.config["sshd_policy"]
        ssh_window = int(ssh_policy["window_seconds"])
        for source_ip, new_rows in ssh_by_ip.items():
            earliest = min(int(item["occurred_epoch"]) for item in new_rows) - ssh_window
            latest = max(int(item["occurred_epoch"]) for item in new_rows) + ssh_window
            rows = self.db.ssh_failures(source_ip, earliest, latest)
            for rule_id, evidence in self.find_ssh_candidates(rows):
                incident_uuid = self.db.create_or_merge_incident(
                    source_ip,
                    rule_id,
                    evidence,
                    int(ssh_policy["incident_merge_seconds"]),
                )
                LOG.warning(
                    "OpenSSH authentication incident %s: ip=%s rule=%s events=%d accounts=%d",
                    incident_uuid,
                    source_ip,
                    rule_id,
                    len(evidence),
                    len({row["account_key"] for row in evidence if row["account_key"]}),
                )

    def qualify_persistent_wordpress(
        self,
        rows: Sequence[sqlite3.Row],
    ) -> tuple[str, list[sqlite3.Row]] | None:
        if not rows:
            return None
        policy = self.config["persistent_wordpress_policy"]
        accounts = {
            str(row["account_key"])
            for row in rows
            if row["account_key"]
        }
        if (
            len(rows) >= int(policy["failure_threshold"])
            and len(accounts) >= int(policy["distinct_accounts"])
        ):
            return "wordpress-persistent-credential-spray", list(rows)
        per_account: dict[str, list[sqlite3.Row]] = {}
        for row in rows:
            if row["account_key"]:
                per_account.setdefault(
                    str(row["account_key"]),
                    [],
                ).append(row)
        if per_account:
            evidence = max(
                per_account.values(),
                key=len,
            )
            if len(evidence) >= int(policy["single_account_threshold"]):
                return (
                    "wordpress-persistent-single-account-bruteforce",
                    evidence,
                )
        return None
    def find_candidates(self, rows: Sequence[sqlite3.Row]) -> list[tuple[str, list[sqlite3.Row]]]:
        policy = self.config["policy"]
        window_seconds = int(policy["window_seconds"])
        candidates: list[tuple[str, list[sqlite3.Row]]] = []
        segment: list[sqlite3.Row] = []
        previous_epoch: int | None = None
        for row in rows:
            current = int(row["occurred_epoch"])
            if previous_epoch is not None and current - previous_epoch > window_seconds:
                candidate = self.qualify_segment(segment)
                if candidate is not None:
                    candidates.append(candidate)
                segment = []
            segment.append(row)
            previous_epoch = current
        candidate = self.qualify_segment(segment)
        if candidate is not None:
            candidates.append(candidate)
        return candidates

    def qualify_segment(self, segment: Sequence[sqlite3.Row]) -> tuple[str, list[sqlite3.Row]] | None:
        if not segment:
            return None
        policy = self.config["policy"]
        window_seconds = int(policy["window_seconds"])
        threshold = int(policy["failure_threshold"])
        distinct_required = int(policy["distinct_accounts"])
        single_threshold = int(policy["single_account_threshold"])
        active: deque[sqlite3.Row] = deque()
        primary = False
        single = False
        single_key: str | None = None
        for row in segment:
            current = int(row["occurred_epoch"])
            while active and int(active[0]["occurred_epoch"]) < current - window_seconds:
                active.popleft()
            active.append(row)
            accounts = {item["account_key"] for item in active if item["account_key"]}
            if len(active) >= threshold and len(accounts) >= distinct_required:
                primary = True
                break
            counts: dict[str, int] = {}
            for item in active:
                key = item["account_key"]
                if key:
                    counts[key] = counts.get(key, 0) + 1
            if counts and max(counts.values()) >= single_threshold:
                single = True
                single_key = max(counts, key=counts.get)
                break
        if primary:
            return "wordpress-credential-spray", list(segment)
        if single and single_key is not None:
            return (
                "wordpress-single-account-bruteforce",
                [item for item in segment if item["account_key"] == single_key],
            )
        return None

    def find_web_probe_candidates(
        self,
        rows: Sequence[sqlite3.Row],
    ) -> list[list[sqlite3.Row]]:
        if not rows:
            return []
        window = int(self.config["web_policy"]["window_seconds"])
        candidates: list[list[sqlite3.Row]] = []
        segment: list[sqlite3.Row] = []
        previous_epoch: int | None = None
        for row in rows:
            current = int(row["occurred_epoch"])
            if previous_epoch is not None and current - previous_epoch > window:
                candidate = self.qualify_web_probe_segment(segment)
                if candidate is not None:
                    candidates.append(candidate)
                segment = []
            segment.append(row)
            previous_epoch = current
        candidate = self.qualify_web_probe_segment(segment)
        if candidate is not None:
            candidates.append(candidate)
        return candidates

    def qualify_web_probe_segment(
        self,
        rows: Sequence[sqlite3.Row],
    ) -> list[sqlite3.Row] | None:
        if not rows:
            return None
        policy = self.config["web_policy"]
        window = int(policy["window_seconds"])
        threshold = int(policy["suspicious_threshold"])
        distinct_targets = int(policy["distinct_targets"])
        immediate_statuses = {
            int(value) for value in policy.get("immediate_statuses", [444])
        }
        active: deque[sqlite3.Row] = deque()
        evidence_start_epoch: int | None = None
        for row in rows:
            current = int(row["occurred_epoch"])
            while active and int(active[0]["occurred_epoch"]) < current - window:
                active.popleft()
            active.append(row)
            categories = set()
            targets = set()
            for item in active:
                targets.add(str(item["request_path"] or ""))
                try:
                    metadata = json.loads(str(item["metadata_json"] or "{}"))
                except json.JSONDecodeError:
                    metadata = {}
                categories.add(str(metadata.get("probe_category", "")))
            high_volume = "high-volume-web-scanner" in categories
            immediate_status = False
            suspicious_server_error = False
            for item in active:
                try:
                    metadata = json.loads(str(item["metadata_json"] or "{}"))
                except json.JSONDecodeError:
                    metadata = {}
                status = metadata.get("http_status")
                if isinstance(status, int) and status in immediate_statuses:
                    immediate_status = True
                if (
                    metadata.get("probe_category") != "high-volume-web-scanner"
                    and isinstance(status, int)
                    and 500 <= status <= 599
                ):
                    suspicious_server_error = True
                    break
            if evidence_start_epoch is None and (
                immediate_status
                or high_volume
                or suspicious_server_error
                or (
                    len(active) >= threshold
                    and len(targets) >= distinct_targets
                )
            ):
                evidence_start_epoch = int(active[0]["occurred_epoch"])

        if evidence_start_epoch is None:
            return None
        return [
            row
            for row in rows
            if int(row["occurred_epoch"]) >= evidence_start_epoch
        ]

    def find_ssh_candidates(self, rows: Sequence[sqlite3.Row]) -> list[tuple[str, list[sqlite3.Row]]]:
        policy = self.config["sshd_policy"]
        window_seconds = int(policy["window_seconds"])
        candidates: list[tuple[str, list[sqlite3.Row]]] = []
        segment: list[sqlite3.Row] = []
        previous_epoch: int | None = None
        for row in rows:
            current = int(row["occurred_epoch"])
            if previous_epoch is not None and current - previous_epoch > window_seconds:
                candidate = self.qualify_ssh_segment(segment)
                if candidate is not None:
                    candidates.append(candidate)
                segment = []
            segment.append(row)
            previous_epoch = current
        candidate = self.qualify_ssh_segment(segment)
        if candidate is not None:
            candidates.append(candidate)
        return candidates

    def qualify_ssh_segment(self, segment: Sequence[sqlite3.Row]) -> tuple[str, list[sqlite3.Row]] | None:
        if not segment:
            return None
        policy = self.config["sshd_policy"]
        window_seconds = int(policy["window_seconds"])
        threshold = int(policy["failure_threshold"])
        distinct_required = int(policy["distinct_accounts"])
        single_threshold = int(policy["single_account_threshold"])
        active: deque[sqlite3.Row] = deque()
        primary = False
        single_key: str | None = None
        for row in segment:
            current = int(row["occurred_epoch"])
            while active and int(active[0]["occurred_epoch"]) < current - window_seconds:
                active.popleft()
            active.append(row)
            accounts = {item["account_key"] for item in active if item["account_key"]}
            if len(active) >= threshold and len(accounts) >= distinct_required:
                primary = True
                break
            counts: dict[str, int] = {}
            for item in active:
                key = item["account_key"]
                if key:
                    counts[key] = counts.get(key, 0) + 1
            if counts:
                key = max(counts, key=counts.get)
                if counts[key] >= single_threshold:
                    single_key = key
                    break
        if primary:
            return "sshd-credential-spray", list(segment)
        if single_key is not None:
            return (
                "sshd-single-account-bruteforce",
                [
                    item
                    for item in segment
                    if item["account_key"] == single_key
                ],
            )
        return None

    def retry_pending_incidents(self) -> None:
        reporting = self.config["abuse_reporting"]
        reporting_enabled = bool(reporting.get("enabled"))
        max_reports = int(reporting["max_reports_per_run"])
        processed_reports = 0

        for incident in self.db.pending_incidents(
            retry_dry_run=bool(self.config["crowdsec"].get("enabled")),
            retry_disabled_reports=reporting_enabled,
            include_reports=not bool(
                self.config["report_batching"].get("enabled")
            ),
        ):
            incident_uuid = str(incident["incident_uuid"])
            decision_states = {"pending", "failed"}
            if self.config["crowdsec"].get("enabled"):
                decision_states.add("dry-run")
            if incident["decision_status"] in decision_states:
                status, detail = self.apply_decision(incident)
                self.db.update_incident(
                    incident_uuid,
                    decision_status=status,
                    decision_detail=detail,
                )

            incident = self.db.incident(incident_uuid)
            if self.config["report_batching"].get("enabled"):
                # Enforcement is immediate; provider communication is handled by the hourly
                # CIDR report-batch service. Leave report_status queued.
                continue
            report_states = {"pending", "failed", "deferred"}
            if reporting_enabled:
                report_states.update({"disabled", "no-contact"})
            if incident["report_status"] not in report_states:
                continue
            if int(incident["next_report_after_epoch"] or 0) > int(utc_now().timestamp()):
                continue

            if not reporting_enabled:
                self.db.update_incident(
                    incident_uuid,
                    report_status="disabled",
                    report_detail="Abuse reporting disabled in configuration",
                    next_report_after_epoch=0,
                )
                continue

            gate = self.report_time_gate(incident)
            if gate is not None:
                status, detail = gate
                self.db.update_incident(
                    incident_uuid,
                    report_status=status,
                    report_detail=detail,
                    next_report_after_epoch=0,
                )
                self.db.record_report_attempt(
                    incident_uuid,
                    [],
                    status,
                    detail,
                    test_mode=bool(reporting.get("test_mode")),
                )
                continue

            # Limit both enrichment work and outbound mail attempts per collector run.
            if processed_reports >= max_reports:
                continue
            processed_reports += 1

            try:
                enrichment = self.enrich(str(incident["source_ip"]))
            except Exception as exc:
                if reporting.get("test_mode"):
                    detail = f"Enrichment unavailable in test mode: {exc}"
                    try:
                        fallback_cidr = candidate_network(str(incident["source_ip"]))
                    except ValueError:
                        fallback_cidr = incident["network_cidr"]
                    enrichment = {
                        "network_cidr": (
                            incident["registered_cidr"]
                            or incident["network_cidr"]
                            or fallback_cidr
                        ),
                        "network_name": None,
                        "asn": incident["asn"],
                        "asn_holder": incident["asn_holder"],
                        "abuse_emails": [],
                        "network_class": incident["network_class"] or "unknown",
                        "_test_enrichment_error": detail,
                    }
                    LOG.warning(
                        "Enrichment failed for %s; continuing in test mode: %s",
                        incident["source_ip"],
                        exc,
                    )
                else:
                    detail = f"Enrichment failed before abuse report: {exc}"
                    next_epoch = self.report_retry_epoch()
                    self.db.update_incident(
                        incident_uuid,
                        report_status="failed",
                        report_detail=detail,
                        next_report_after_epoch=next_epoch,
                    )
                    self.db.record_report_attempt(
                        incident_uuid,
                        [],
                        "failed",
                        detail,
                        test_mode=False,
                    )
                    LOG.warning("Enrichment failed for %s: %s", incident["source_ip"], exc)
                    continue
            self.db.update_incident(
                incident_uuid,
                registered_cidr=enrichment.get("network_cidr"),
                asn=enrichment.get("asn"),
                asn_holder=enrichment.get("asn_holder"),
                network_class=enrichment.get("network_class", "unknown"),
            )
            incident = self.db.incident(incident_uuid)
            recipients = self.report_recipients(enrichment)
            if not recipients:
                detail = "No RDAP abuse email was found"
                next_epoch = self.report_retry_epoch()
                self.db.update_incident(
                    incident_uuid,
                    report_status="no-contact",
                    report_detail=detail,
                    next_report_after_epoch=next_epoch,
                )
                self.db.record_report_attempt(
                    incident_uuid,
                    [],
                    "no-contact",
                    detail,
                    test_mode=bool(reporting.get("test_mode")),
                )
                continue

            recipient_gate = self.report_recipient_gate(recipients)
            if recipient_gate is not None:
                status, detail, next_epoch = recipient_gate
                self.db.update_incident(
                    incident_uuid,
                    report_status=status,
                    report_detail=detail,
                    report_recipient=", ".join(recipients),
                    next_report_after_epoch=next_epoch,
                )
                self.db.record_report_attempt(
                    incident_uuid,
                    recipients,
                    status,
                    detail,
                    test_mode=bool(reporting.get("test_mode")),
                )
                continue

            status, detail, message_id = self.send_abuse_report(
                incident,
                enrichment,
                recipients,
            )
            now_epoch = int(utc_now().timestamp())
            update: dict[str, Any] = {
                "report_status": status,
                "report_detail": detail,
                "report_recipient": ", ".join(recipients),
                "report_message_id": message_id,
            }
            if status == "sent":
                update["report_sent_epoch"] = now_epoch
                update["next_report_after_epoch"] = 0
            elif status == "failed":
                update["next_report_after_epoch"] = self.report_retry_epoch(now_epoch)
            else:
                update["next_report_after_epoch"] = 0
            self.db.update_incident(incident_uuid, **update)
            self.db.record_report_attempt(
                incident_uuid,
                recipients,
                status,
                detail,
                test_mode=bool(reporting.get("test_mode")),
                message_id=message_id,
                attempted_epoch=now_epoch,
            )

    def report_time_gate(self, incident: sqlite3.Row) -> tuple[str, str] | None:
        settings = self.config["abuse_reporting"]
        now_epoch = int(utc_now().timestamp())
        maximum_age = int(settings["max_report_age_hours"]) * 3600
        age = now_epoch - int(incident["last_seen_epoch"])
        if age > maximum_age:
            return (
                "suppressed",
                f"Incident is older than max_report_age_hours={settings['max_report_age_hours']}",
            )
        cutoff = str(settings.get("report_not_before_utc", "")).strip()
        if cutoff:
            cutoff_epoch = int(parse_time(cutoff).timestamp())
            if int(incident["last_seen_epoch"]) < cutoff_epoch:
                return (
                    "suppressed",
                    f"Incident last_seen={incident['last_seen']} predates report_not_before_utc={utc_text(parse_time(cutoff))}",
                )
        legacy = self.config.get("legacy_reporting", {})
        if legacy.get("suppress_matching_markers"):
            marker = self.db.legacy_report_match(str(incident["source_ip"]), str(incident["first_seen"]))
            if marker is not None:
                return (
                    "suppressed",
                    f"Legacy reporter marker already covers {marker['source_ip']} on {marker['report_date']}",
                )
        return None

    def report_recipients(self, enrichment: Mapping[str, Any]) -> list[str]:
        settings = self.config["abuse_reporting"]
        if settings.get("test_mode"):
            candidates = [str(settings.get("recipient_override", ""))]
        else:
            candidates = [str(item) for item in enrichment.get("abuse_emails", [])]
        return sorted({item.strip().lower() for item in candidates if valid_email_header(item)})

    def report_recipient_gate(self, recipients: Sequence[str]) -> tuple[str, str, int] | None:
        settings = self.config["abuse_reporting"]
        now_epoch = int(utc_now().timestamp())
        cooldown_seconds = int(settings["recipient_cooldown_minutes"]) * 60
        daily_limit = int(settings["max_reports_per_recipient_per_day"])
        day_start = now_epoch - 86400
        blocked_until = 0
        reasons: list[str] = []
        test_mode = bool(settings.get("test_mode"))
        for recipient in recipients:
            count, last_epoch, oldest_epoch = self.db.recipient_report_stats(
                recipient,
                test_mode=test_mode,
                since_epoch=day_start,
            )
            if cooldown_seconds and last_epoch is not None and last_epoch + cooldown_seconds > now_epoch:
                blocked_until = max(blocked_until, last_epoch + cooldown_seconds)
                reasons.append(f"cooldown active for {recipient}")
            if count >= daily_limit:
                daily_reset = (oldest_epoch or now_epoch) + 86400
                blocked_until = max(blocked_until, daily_reset)
                reasons.append(f"rolling 24-hour limit reached for {recipient}")
        if reasons:
            return "deferred", "; ".join(sorted(set(reasons))), blocked_until
        return None

    def report_retry_epoch(self, now_epoch: int | None = None) -> int:
        current = int(now_epoch if now_epoch is not None else utc_now().timestamp())
        return current + int(self.config["abuse_reporting"]["retry_backoff_minutes"]) * 60

    def trusted_ip(self, source_ip: str) -> bool:
        address = ipaddress.ip_address(source_ip)
        return any(address in network for network in self.trusted)

    def source_protection_status(self, source_ip: str) -> tuple[str, str]:
        try:
            address = ipaddress.ip_address(source_ip)
        except ValueError:
            return "protected", "Malformed source IP"
        if self.trusted_ip(source_ip):
            return "protected", "Address matches collector trusted_cidrs"
        if not address.is_global:
            return "protected", "Address is not globally routable"

        settings = self.config["crowdsec"]
        cscli = str(settings["cscli_path"])
        timeout = int(settings["command_timeout_seconds"])
        try:
            check = subprocess.run(
                [cscli, "allowlists", "check", source_ip],
                text=True, capture_output=True, timeout=timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return "error", f"Could not verify CrowdSec allowlist: {exc}"
        combined = (check.stdout + "\n" + check.stderr).lower()
        if "is allowlisted" in combined:
            return "protected", "CrowdSec reports address is allowlisted"
        if check.returncode not in (0, 1):
            detail = clean_optional(f"Allowlist check failed: {combined}", 1000) or "Allowlist check failed"
            return "error", detail
        return "unprotected", "Address is not allowlisted"

    def apply_decision(self, incident: sqlite3.Row) -> tuple[str, str]:
        source_ip = str(incident["source_ip"])
        settings = self.config["crowdsec"]
        if not settings.get("enabled"):
            return "dry-run", "CrowdSec enforcement disabled in configuration"
        if (
            str(incident["rule_id"]) in REGISTRATION_RULES
            and not self.config["registration_abuse_policy"].get("crowdsec_enforcement")
        ):
            return "dry-run", (
                "Registration-abuse CrowdSec enforcement is operator-gated "
                "(registration_abuse_policy.crowdsec_enforcement is false)"
            )
        if (
            str(incident["rule_id"]) in MAIL_RULES
            and not self.config["mail_account_policy"].get("crowdsec_enforcement")
        ):
            return "dry-run", (
                "Mail account slow-burn CrowdSec enforcement is operator-gated "
                "(mail_account_policy.crowdsec_enforcement is false)"
            )
        if (
            str(incident["rule_id"]) == MAIL_PROBE_RULE
            and not self.config["mail_account_policy"].get("probe_crowdsec_enforcement")
        ):
            return "dry-run", (
                "Mail account-probe CrowdSec enforcement is operator-gated "
                "(mail_account_policy.probe_crowdsec_enforcement is false)"
            )
        maximum_age = int(self.config["policy"]["max_enforcement_age_days"]) * 86400
        if int(utc_now().timestamp()) - int(incident["last_seen_epoch"]) > maximum_age:
            return "stale", "Incident is older than the configured enforcement window"
        protection, protection_detail = self.source_protection_status(source_ip)
        if protection == "protected":
            return "refused", protection_detail
        if protection == "error":
            return "failed", protection_detail
        cscli = str(settings["cscli_path"])
        timeout = int(settings["command_timeout_seconds"])
        reason_prefix = str(self.config["policy"]["reason_prefix"]).rstrip("/")
        reason = f"{reason_prefix}/{incident['rule_id']}"
        duration = str(self.config["policy"]["ban_duration"])
        if str(incident["rule_id"]) in MAIL_RULES:
            duration = str(self.config["mail_account_policy"]["ban_duration"])
        elif str(incident["rule_id"]) == MAIL_PROBE_RULE:
            duration = str(self.config["mail_account_policy"]["probe_ban_duration"])
        elif str(incident["rule_id"]) in REGISTRATION_RULES:
            duration = str(self.config["registration_abuse_policy"]["ban_duration"])
        command = [
            cscli, "decisions", "add", "--ip", source_ip,
            "--duration", duration,
            "--reason", reason,
        ]
        try:
            result = subprocess.run(
                command, text=True, capture_output=True, timeout=timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return "failed", f"CrowdSec decision command failed: {exc}"
        output = clean_optional((result.stdout + "\n" + result.stderr).strip(), 1500) or ""
        if result.returncode == 0:
            return "applied", output or "CrowdSec decision added"
        if "already" in output.lower() or "existing" in output.lower():
            return "existing", output
        return "failed", output or f"cscli exited {result.returncode}"

    def enrich(self, source_ip: str) -> dict[str, Any]:
        settings = self.config["enrichment"]
        if not settings.get("enabled"):
            return {"abuse_emails": [], "network_class": "unknown"}
        if source_ip in self._enrichment_results:
            return dict(self._enrichment_results[source_ip])
        if source_ip in self._enrichment_errors:
            raise CollectorError(self._enrichment_errors[source_ip])
        cached = self.db.cache_get(source_ip, int(utc_now().timestamp()))
        if cached is not None:
            result = {
                "network_cidr": cached["network_cidr"],
                "network_name": cached["network_name"],
                "asn": cached["asn"],
                "asn_holder": cached["asn_holder"],
                "abuse_emails": json.loads(cached["abuse_emails_json"]),
            }
            result["network_class"] = self.network_class(result.get("asn"))
            self._enrichment_results[source_ip] = dict(result)
            return result
        try:
            rdap_token = urllib.parse.quote(source_ip, safe=":")
            ripe_token = urllib.parse.quote(source_ip, safe="")
            rdap = self.fetch_json(str(settings["rdap_url"]).format(ip=rdap_token))
            ripe = self.fetch_json(
                str(settings["ripe_prefix_url"]).format(ip=ripe_token),
                optional=True,
            )
            abuse_emails = sorted(extract_abuse_emails(rdap))
            network_cidr = rdap_network(rdap) or ripe_value(ripe, "prefix") or candidate_network(source_ip)
            asn, asn_holder = ripe_asn_details(ripe)
            data = {
                "network_cidr": network_cidr,
                "network_name": clean_optional(rdap.get("name") or rdap.get("handle"), 255),
                "asn": asn,
                "asn_holder": clean_optional(asn_holder, 255),
                "abuse_emails": abuse_emails,
                "raw": {"rdap": rdap, "ripe": ripe},
            }
            data["network_class"] = self.network_class(asn)
            self.db.cache_put(source_ip, data, int(settings["cache_days"]))
            self._enrichment_results[source_ip] = dict(data)
            return data
        except Exception as exc:
            message = str(exc)
            self._enrichment_errors[source_ip] = message
            if isinstance(exc, CollectorError):
                raise
            raise CollectorError(message) from exc

    def network_class(self, asn: int | None) -> str:
        if asn is None:
            return "unknown"
        mapping = self.config["enrichment"].get("asn_classifications", {})
        value = str(mapping.get(str(asn), "unknown")).lower()
        return value if value in {"hosting", "retail", "mobile", "institutional", "unknown"} else "unknown"

    def fetch_json(self, url: str, optional: bool = False) -> dict[str, Any]:
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": str(self.config["enrichment"]["user_agent"])},
        )
        try:
            with urllib.request.urlopen(request, timeout=int(self.config["enrichment"]["timeout_seconds"])) as response:
                data = response.read(4 * 1024 * 1024 + 1)
                if len(data) > 4 * 1024 * 1024:
                    raise CollectorError("Enrichment response exceeded size limit")
                decoded = json.loads(data.decode("utf-8"))
                return decoded if isinstance(decoded, dict) else {}
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            socket.timeout,
            TimeoutError,
            ConnectionError,
            json.JSONDecodeError,
            UnicodeDecodeError,
        ) as exc:
            if optional:
                return {}
            raise CollectorError(f"Enrichment request failed: {exc}") from exc

    def send_network_report(
        self,
        network_cidr: str,
        report_type: str = "network_escalation",
    ) -> tuple[str, str, str | None]:
        normalized = str(ipaddress.ip_network(network_cidr, strict=False))
        if report_type == "network_escalation" and self.db.network_report_sent(normalized, report_type):
            return "suppressed", "Network escalation report was already sent", None
        if report_type == "network_update" and self.db.network_report_sent_today(normalized, report_type):
            return "suppressed", "A network update was already sent today", None
        case = self.db.conn.execute(
            "SELECT * FROM network_cases WHERE network_cidr=?", (normalized,)
        ).fetchone()
        if case is None:
            raise CollectorError(f"Network case not found: {normalized}")
        if report_type == "network_escalation" and str(case["status"]) != "blocked":
            raise CollectorError("Network escalation mail requires the case to be marked blocked")
        incidents = self.db.network_case_incidents(normalized)
        if not incidents:
            raise CollectorError("Network case has no qualifying incidents")
        representative = incidents[0]
        enrichment = self.enrich(str(representative["source_ip"]))
        recipients = self.report_recipients(enrichment)
        if not recipients:
            detail = "No RDAP abuse email was found for network case"
            self.db.record_network_report(normalized, report_type, "no-contact", None, detail, None)
            return "no-contact", detail, None
        settings = self.config["abuse_reporting"]
        if not settings.get("enabled"):
            return "disabled", "Abuse reporting disabled in configuration", None
        recipient_gate = self.report_recipient_gate(recipients)
        if recipient_gate is not None:
            status, detail, _ = recipient_gate
            self.db.record_network_report(normalized, report_type, status, ", ".join(recipients), detail, None)
            return status, detail, None
        unique_ips = sorted({str(row["source_ip"]) for row in incidents})
        message = EmailMessage()
        message["From"] = str(settings["from"])
        message["To"] = ", ".join(recipients)
        if not settings.get("test_mode") and str(settings.get("admin_copy", "")).strip():
            message["Bcc"] = str(settings["admin_copy"]).strip()
        message["Date"] = email.utils.format_datetime(utc_now())
        message_id = email.utils.make_msgid(domain=str(settings["message_id_domain"]))
        message["Message-ID"] = message_id
        label = " TEST" if settings.get("test_mode") else ""
        action = "blocked" if str(case["status"]) == "blocked" else str(case["status"])
        message["Subject"] = f"{settings['subject_prefix']}{label} Network escalation for {normalized}"
        body = [
            "This is an automated network-level abuse escalation from a self-hosted server operator.",
            "",
            f"Network CIDR: {normalized}",
            f"Network case status: {case['status']}",
            f"Action taken: the CIDR has been {action} by operator policy",
            f"Distinct hostile source IPs: {case['hostile_ips']}",
            f"Qualifying incidents: {case['incident_count']}",
            f"Qualifying hostile events: {case['event_count']}",
            f"Active days: {case['active_days']}",
            f"Observed interval: {case['first_seen'] or 'unknown'} to {case['last_seen'] or 'unknown'}",
            f"Representative hostile IPs: {', '.join(unique_ips[:20])}",
            f"Registered network: {enrichment.get('network_cidr') or 'unknown'}",
            f"Network name: {enrichment.get('network_name') or 'unknown'}",
            f"ASN: {enrichment.get('asn') or 'unknown'} {enrichment.get('asn_holder') or ''}".rstrip(),
            "",
            "Only independently qualifying Argent Sentinel incidents are included in these totals.",
            "Please investigate the responsible systems or customers and take appropriate action.",
        ]
        if settings.get("test_mode"):
            body.extend([
                "",
                "TEST MODE: This report was sent only to the configured recipient override.",
                "No provider abuse contact or administrative Bcc recipient received this message.",
            ])
        message.set_content("\n".join(body) + "\n")
        try:
            result = subprocess.run(
                sendmail_argv(settings["sendmail_path"], settings.get("from")),
                input=message.as_bytes(), capture_output=True,
                timeout=int(settings["send_timeout_seconds"]), check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            status, detail = "failed", f"sendmail failed: {exc}"
        else:
            if result.returncode == 0:
                status, detail = "sent", f"Network report sent to {', '.join(recipients)}"
            else:
                status = "failed"
                detail = clean_optional(result.stderr.decode("utf-8", "replace"), 1000) or f"sendmail exited {result.returncode}"
        self.db.record_network_report(
            normalized, report_type, status, ", ".join(recipients), detail, message_id
        )
        return status, detail, message_id

    @staticmethod
    def _report_value(row: Any, key: str, default: Any = None) -> Any:
        if isinstance(row, Mapping):
            return row.get(key, default)
        try:
            return row[key]
        except (KeyError, IndexError, TypeError):
            return default

    @staticmethod
    def _report_metadata(row: Any) -> dict[str, Any]:
        """Event metadata for outbound reports, minus local-only mail classification."""
        raw = Collector._report_value(row, "metadata_json", "{}")
        if isinstance(raw, Mapping):
            parsed: Any = dict(raw)
        else:
            try:
                parsed = json.loads(str(raw or "{}"))
            except (TypeError, json.JSONDecodeError):
                return {}
        if not isinstance(parsed, dict):
            return {}
        return {key: value for key, value in parsed.items() if key not in MAIL_PRIVATE_METADATA}

    @staticmethod
    def _report_unique(values: Sequence[Any]) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for value in values:
            cleaned = clean_optional(value, 2048)
            if not cleaned or cleaned in seen:
                continue
            seen.add(cleaned)
            result.append(cleaned)
        return result

    @staticmethod
    def _report_host(value: Any) -> str | None:
        cleaned = clean_optional(value, 255)
        if not cleaned or cleaned in {"_", "-"}:
            return None
        if cleaned.startswith("[") and "]" in cleaned:
            cleaned = cleaned[1:cleaned.index("]")]
        elif cleaned.count(":") == 1:
            candidate, port = cleaned.rsplit(":", 1)
            if port.isdigit():
                cleaned = candidate
        return cleaned.rstrip(".").lower() or None

    def _report_target_hosts(
        self,
        evidence: Sequence[Any],
        network_evidence: Sequence[Any],
    ) -> list[str]:
        values: list[Any] = []
        for row in network_evidence:
            values.extend((
                self._report_value(row, "host"),
                self._report_value(row, "server_name"),
            ))
        for row in evidence:
            metadata = self._report_metadata(row)
            values.append(metadata.get("host"))
        hosts: list[str] = []
        seen: set[str] = set()
        for value in values:
            host = self._report_host(value)
            if not host or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
        return hosts

    def _configured_public_targets(self, host: str | None = None) -> list[str]:
        configured = self.config["abuse_reporting"].get("public_target_ips", [])
        values: list[Any] = []
        if isinstance(configured, Mapping):
            values.extend(configured.get("*", []) if isinstance(configured.get("*"), list) else [])
            if host:
                host_values = configured.get(host, [])
                values.extend(host_values if isinstance(host_values, list) else [])
        elif isinstance(configured, list):
            values.extend(configured)
        result: list[str] = []
        for value in values:
            try:
                address = ipaddress.ip_address(str(value))
            except ValueError:
                continue
            normalized = str(address)
            if normalized not in result:
                result.append(normalized)
        return result

    def _resolve_public_targets(
        self,
        hosts: Sequence[str],
        observed_destinations: Sequence[Any],
    ) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
        settings = self.config["abuse_reporting"]
        resolution: dict[str, dict[str, list[str]]] = {}
        all_targets: list[str] = []

        def add_target(host: str, value: Any) -> None:
            try:
                address = ipaddress.ip_address(str(value))
            except ValueError:
                return
            if not address.is_global:
                return
            normalized = str(address)
            family = "A" if address.version == 4 else "AAAA"
            bucket = resolution.setdefault(host, {"A": [], "AAAA": []})[family]
            if normalized not in bucket:
                bucket.append(normalized)
            if normalized not in all_targets:
                all_targets.append(normalized)

        for host in hosts:
            for value in self._configured_public_targets(host):
                add_target(host, value)

        for value in self._configured_public_targets(None):
            add_target("*", value)

        if settings.get("resolve_target_dns"):
            for host in hosts:
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    pass
                else:
                    add_target(host, host)
                    continue
                try:
                    answers = socket.getaddrinfo(
                        host,
                        None,
                        family=socket.AF_UNSPEC,
                        type=socket.SOCK_STREAM,
                    )
                except (OSError, socket.gaierror):
                    continue
                for answer in answers:
                    sockaddr = answer[4]
                    if sockaddr:
                        add_target(host, sockaddr[0])

        for value in observed_destinations:
            try:
                address = ipaddress.ip_address(str(value))
            except ValueError:
                continue
            if address.is_global:
                add_target("(observed destination)", address)

        return resolution, all_targets

    def _select_public_destination(
        self,
        observed_destination: Any,
        host: str | None,
        resolution: Mapping[str, Mapping[str, Sequence[str]]],
        all_targets: Sequence[str],
    ) -> str | None:
        observed: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
        if observed_destination not in (None, ""):
            try:
                observed = ipaddress.ip_address(str(observed_destination))
            except ValueError:
                observed = None
        if observed is not None and observed.is_global:
            return str(observed)

        preferred_version = observed.version if observed is not None else None
        candidates: list[str] = []
        for key in (host, "*", "(observed destination)"):
            if not key or key not in resolution:
                continue
            record = resolution[key]
            if preferred_version == 4:
                candidates.extend(record.get("A", []))
            elif preferred_version == 6:
                candidates.extend(record.get("AAAA", []))
            candidates.extend(record.get("A", []))
            candidates.extend(record.get("AAAA", []))
        candidates.extend(all_targets)
        return self._report_unique(candidates)[0] if candidates else None

    def _source_reverse_dns(self, source_ip: str) -> str:
        if not self.config["abuse_reporting"].get("resolve_source_rdns"):
            return "(lookup disabled)"
        try:
            return socket.gethostbyaddr(source_ip)[0]
        except (OSError, socket.herror, socket.gaierror):
            return "(none)"

    def _report_connections(
        self,
        incident: Any,
        evidence: Sequence[Any],
        network_evidence: Sequence[Any],
        resolution: Mapping[str, Mapping[str, Sequence[str]]],
        all_targets: Sequence[str],
    ) -> list[dict[str, Any]]:
        source_ip = str(self._report_value(incident, "source_ip", "unknown"))
        connections: list[dict[str, Any]] = []
        fingerprints: set[tuple[Any, ...]] = set()

        def append_connection(row: Any, *, network: bool) -> None:
            metadata = {} if network else self._report_metadata(row)
            host = self._report_host(
                self._report_value(row, "host")
                or self._report_value(row, "server_name")
                or metadata.get("host")
            )
            observed_destination = self._report_value(row, "destination_ip")
            destination_port = self._report_value(row, "destination_port")
            tls_protocol = self._report_value(row, "tls_protocol")
            application_protocol = self._report_value(row, "application_protocol")
            service = str(
                self._report_value(row, "service") or ""
            ).strip().lower()
            normalized_application = str(
                application_protocol or ""
            ).strip().lower()
            if (
                service == "sshd"
                or normalized_application.startswith("ssh")
            ):
                scheme = "ssh"
            elif (
                tls_protocol
                or destination_port == 443
                or normalized_application.startswith("https")
            ):
                scheme = "https"
            elif (
                service in {"nginx", "wordpress"}
                or normalized_application.startswith("http")
                or self._report_value(row, "request_method")
                or self._report_value(row, "request_uri")
                or self._report_value(row, "request_path")
            ):
                scheme = "http"
            else:
                scheme = normalized_application or None
            request_uri = (
                self._report_value(row, "request_uri")
                if network
                else self._report_value(row, "request_path")
            )
            http_status = (
                self._report_value(row, "http_status")
                if network
                else metadata.get("http_status")
            )
            category = metadata.get("probe_category")
            connection = {
                "occurred_at": clean_optional(
                    self._report_value(row, "occurred_at"), 64
                ),
                "source_ip": clean_optional(
                    self._report_value(row, "source_ip") or source_ip, 64
                ) or source_ip,
                "source_port": self._report_value(row, "source_port"),
                "observed_destination_ip": clean_optional(observed_destination, 64),
                "public_destination_ip": self._select_public_destination(
                    observed_destination, host, resolution, all_targets
                ),
                "destination_port": destination_port,
                "host": host,
                "server_name": self._report_host(
                    self._report_value(row, "server_name")
                ),
                "scheme": scheme,
                "transport_protocol": clean_optional(
                    self._report_value(row, "transport_protocol"), 32
                ),
                "application_protocol": clean_optional(application_protocol, 64),
                "tls_protocol": clean_optional(tls_protocol, 64),
                "request_method": clean_optional(
                    self._report_value(row, "request_method"), 16
                ),
                "request_uri": clean_optional(request_uri, 2048),
                "http_status": http_status,
                "probe_category": clean_optional(category, 128),
                "user_agent": clean_optional(
                    self._report_value(row, "user_agent"), 512
                ),
                "correlation_method": clean_optional(
                    self._report_value(row, "correlation_method"), 64
                ),
            }
            fingerprint = (
                connection["occurred_at"],
                connection["source_ip"],
                connection["source_port"],
                connection["observed_destination_ip"],
                connection["destination_port"],
                connection["request_method"],
                connection["request_uri"],
            )
            if fingerprint in fingerprints:
                return
            fingerprints.add(fingerprint)
            connections.append(connection)

        for row in network_evidence:
            append_connection(row, network=True)
        for row in evidence:
            append_connection(row, network=False)
        return connections

    @staticmethod
    def _count_values(values: Sequence[Any]) -> list[tuple[str, int]]:
        counts: dict[str, int] = {}
        for value in values:
            cleaned = clean_optional(value, 2048)
            if cleaned is None:
                continue
            counts[cleaned] = counts.get(cleaned, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))

    @staticmethod
    def _format_endpoint(address: Any, port: Any) -> str:
        text = clean_optional(address, 128) or "unknown"
        try:
            parsed = ipaddress.ip_address(text)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.version == 6 and port:
            return f"[{text}]:{port}"
        return f"{text}:{port}" if port else text

    def _normalized_evidence_line(self, connection: Mapping[str, Any]) -> str:
        source = self._format_endpoint(
            connection.get("source_ip"), connection.get("source_port")
        )
        destination = self._format_endpoint(
            connection.get("public_destination_ip"),
            connection.get("destination_port"),
        )
        observed = self._format_endpoint(
            connection.get("observed_destination_ip"),
            connection.get("destination_port"),
        )
        request = " ".join(
            value for value in (
                clean_optional(connection.get("request_method"), 16),
                clean_optional(connection.get("request_uri"), 2048),
            ) if value
        ) or "request unavailable"
        pieces = [
            clean_optional(connection.get("occurred_at"), 64) or "time unknown",
            f'src="{source}"',
            f'dst="{destination}"',
        ]
        if connection.get("observed_destination_ip") and (
            connection.get("observed_destination_ip")
            != connection.get("public_destination_ip")
        ):
            pieces.append(f'observed_dst="{observed}"')
        if connection.get("host"):
            pieces.append(f'host="{connection["host"]}"')
        if connection.get("scheme"):
            pieces.append(f'scheme="{connection["scheme"]}"')
        pieces.append(f'request="{request}"')
        if connection.get("http_status") is not None:
            pieces.append(f'status="{connection["http_status"]}"')
        return " ".join(pieces)

    def _xarf_attachment(self, incident: Any, enrichment: Mapping[str, Any], activity: str, connections: Sequence[Mapping[str, Any]], sites: Sequence[str], generated: dt.datetime, evidence_lines: Sequence[str], public_targets: Sequence[str]) -> dict[str, Any]:
        """Build a rule-aware XARF v4.2 connection report."""
        settings = self.config['abuse_reporting']
        source_ip = str(self._report_value(incident, 'source_ip', 'unknown'))
        representative = connections[0] if connections else {}
        from_name, from_address = email.utils.parseaddr(str(settings.get('from', '')))
        operator_name, operator_address = email.utils.parseaddr(str(settings.get('operator_contact', '')))
        reporter_contact = operator_address or from_address
        reporter_domain = clean_optional(settings.get('reporter_org_domain'), 255) or clean_optional(settings.get('message_id_domain'), 255) or ''
        reporter_org = clean_optional(settings.get('reporter_org'), 200) or reporter_domain or str(self.config.get('node', {}).get('fqdn', '')) or 'Server operator'
        if not reporter_contact:
            reporter_contact = f'postmaster@{reporter_domain}'
        reporter = {'org': reporter_org, 'contact': reporter_contact, 'domain': reporter_domain}

        def valid_port(value: Any) -> int | None:
            try:
                port = int(value)
            except (TypeError, ValueError):
                return None
            return port if 1 <= port <= 65535 else None

        def evidence_item(description: str, payload_text: str, content_type: str) -> dict[str, Any]:
            raw = payload_text.encode('utf-8')
            return {'content_type': content_type, 'description': description, 'payload': base64.b64encode(raw).decode('ascii'), 'hash': f'sha256:{hashlib.sha256(raw).hexdigest()}', 'size': len(raw)}
        max_lines = int(settings.get('xarf_max_evidence_lines', 20))
        normalized_lines = list(evidence_lines[:max_lines])
        connection_tuples: list[dict[str, Any]] = []
        for item in connections:
            connection_tuples.append({'timestamp': item.get('occurred_at'), 'source_ip': item.get('source_ip'), 'source_port': valid_port(item.get('source_port')), 'destination_ip': item.get('public_destination_ip'), 'observed_destination_ip': item.get('observed_destination_ip'), 'destination_port': valid_port(item.get('destination_port')), 'destination_fqdn': item.get('host'), 'transport_protocol': clean_optional(item.get('transport_protocol'), 32), 'application_protocol': clean_optional(item.get('application_protocol'), 64), 'tls_protocol': clean_optional(item.get('tls_protocol'), 64), 'scheme': clean_optional(item.get('scheme'), 16), 'request_method': clean_optional(item.get('request_method'), 16), 'request_uri': clean_optional(item.get('request_uri'), 2048), 'http_status': item.get('http_status'), 'probe_category': clean_optional(item.get('probe_category'), 128), 'user_agent': clean_optional(item.get('user_agent'), 1024)})
        tuple_json = json.dumps(connection_tuples, indent=2, sort_keys=True, ensure_ascii=False)
        evidence: list[dict[str, Any]] = [evidence_item('Correlated HTTP connection tuples and request evidence', tuple_json, 'application/json')]
        if normalized_lines:
            evidence.insert(0, evidence_item('Sanitized normalized request evidence', '\n'.join(normalized_lines), 'text/plain'))
        source_port = valid_port(representative.get('source_port'))
        destination_ip = clean_optional(representative.get('public_destination_ip'), 128)
        destination_fqdn = clean_optional(representative.get('host'), 255)
        targeted_ports = sorted({port for item in connections if (port := valid_port(item.get('destination_port'))) is not None})
        targeted_services = self._report_unique([item.get('scheme') for item in connections])
        protocols = self._report_unique([str(item.get('transport_protocol') or '').lower() for item in connections])
        protocol = protocols[0] if len(protocols) == 1 else 'mixed'
        if protocol not in {'tcp', 'udp', 'icmp', 'mixed'}:
            protocol = 'tcp'
        request_paths = self._report_unique([item.get('request_uri') for item in connections])
        methods = self._report_unique([str(item.get('request_method') or '').upper() for item in connections])
        response_codes = sorted({int(item['http_status']) for item in connections if isinstance(item.get('http_status'), int)})
        probe_categories = self._report_unique([item.get('probe_category') for item in connections])
        user_agents = self._report_unique([item.get('user_agent') for item in connections])
        first_seen = clean_optional(self._report_value(incident, 'first_seen'), 64) or utc_text(generated)
        last_seen = clean_optional(self._report_value(incident, 'last_seen'), 64) or first_seen
        incident_uuid = str(self._report_value(incident, 'incident_uuid', uuid.uuid4()))
        rule_id = str(self._report_value(incident, 'rule_id', ''))
        if rule_id.startswith('sshd-'):
            report_type = 'login_attack'
            scan_type = 'credential_attack'
            service = 'ssh'
            tags = ['attack:login', 'service:ssh', f'rule:{rule_id}']
            tuple_description = 'Correlated SSH connection tuples and sanitized authentication evidence'
            normalized_description = 'Sanitized normalized SSH authentication evidence'
        elif rule_id.startswith('mail-'):
            report_type = 'login_attack'
            scan_type = 'credential_attack'
            mail_protocols = {str(item.get('application_protocol') or '').lower() for item in connections} - {''}
            smtp_like = {'smtp', 'submission', 'smtps'}
            if mail_protocols and mail_protocols <= smtp_like:
                service = 'smtp'
            elif len(mail_protocols) == 1:
                service = next(iter(mail_protocols))
            else:
                service = 'mail'
            tags = ['attack:login', 'service:mail', f'rule:{rule_id}']
            tuple_description = 'Correlated mail (IMAP/POP3/SMTP AUTH) connection tuples and sanitized authentication evidence'
            normalized_description = 'Sanitized normalized mail authentication evidence'
        elif rule_id in REGISTRATION_RULES:
            report_type = 'login_attack'
            scan_type = 'credential_attack'
            service = 'wordpress'
            tags = ['attack:registration-abuse', 'service:wordpress', f'rule:{rule_id}']
            tuple_description = 'Correlated WordPress connection tuples and sanitized registration-abuse evidence'
            normalized_description = 'Sanitized normalized WordPress registration-abuse evidence'
        elif rule_id.startswith('wordpress-'):
            report_type = 'login_attack'
            scan_type = 'credential_attack'
            service = 'wordpress'
            tags = ['attack:login', 'service:wordpress', f'rule:{rule_id}']
            tuple_description = 'Correlated WordPress connection tuples and sanitized authentication evidence'
            normalized_description = 'Sanitized normalized WordPress authentication evidence'
        else:
            report_type = 'vulnerability_scan'
            scan_type = 'web_vuln_scan'
            service = 'http'
            tags = ['scan:web_vuln_scan', 'source:nginx', f"rule:{rule_id or 'nginx-hostile-web-probing'}"]
            tuple_description = 'Correlated HTTP connection tuples and request evidence'
            normalized_description = 'Sanitized normalized request evidence'
        if evidence:
            evidence[-1]['description'] = tuple_description
            if normalized_lines:
                evidence[0]['description'] = normalized_description
        report: dict[str, Any] = {'xarf_version': str(settings.get('xarf_version', '4.2.0')), 'report_id': incident_uuid, 'timestamp': first_seen, 'reporter': reporter, 'sender': dict(reporter), 'source_identifier': source_ip, 'category': 'connection', 'type': report_type, 'evidence_source': 'automated_filter', 'scan_type': scan_type, 'service': service, 'protocol': protocol, 'first_seen': first_seen, 'last_seen': last_seen, 'total_requests': max(int(self._report_value(incident, 'event_count', 0) or 0), len(connections), 1), 'evidence': evidence, 'confidence': 1.0, 'description': activity, 'tags': tags, 'affected_sites': list(sites), 'destination_fqdns': list(self._report_unique([item.get('host') for item in connections])), 'public_target_ips': list(public_targets), 'observed_destination_ips': self._report_unique([item.get('observed_destination_ip') for item in connections]), 'registered_network': self._report_value(incident, 'registered_cidr') or enrichment.get('network_cidr'), 'network_name': enrichment.get('network_name'), 'asn': self._report_value(incident, 'asn') or enrichment.get('asn'), 'asn_holder': self._report_value(incident, 'asn_holder') or enrichment.get('asn_holder'), 'probe_categories': probe_categories, 'probed_resources': request_paths, 'http_methods': methods, 'response_codes': response_codes, 'connection_tuples': connection_tuples}
        if source_port is not None:
            report['source_port'] = source_port
        if destination_ip:
            report['destination_ip'] = destination_ip
        if destination_fqdn:
            report['destination_fqdn'] = destination_fqdn
        if targeted_ports:
            report['targeted_ports'] = targeted_ports
        if targeted_services:
            report['targeted_services'] = targeted_services
        if user_agents:
            report['user_agent'] = user_agents[0]
        return report

    def send_abuse_report(self, incident: sqlite3.Row, enrichment: Mapping[str, Any], recipients: Sequence[str]) -> tuple[str, str, str | None]:
        settings = self.config['abuse_reporting']
        if not settings.get('enabled'):
            return ('disabled', 'Abuse reporting disabled in configuration', None)
        if not recipients:
            return ('no-contact', 'No valid abuse-report recipient was supplied', None)
        test_mode = bool(settings.get('test_mode'))
        protection, protection_detail = self.source_protection_status(str(incident['source_ip']))
        production_disposition = f'Source protection check passed: {protection_detail}'
        if protection == 'protected':
            if not test_mode:
                return ('suppressed', protection_detail, None)
            production_disposition = f'Report would normally be suppressed: {protection_detail}'
        elif protection == 'error':
            if not test_mode:
                return ('failed', f'Abuse report withheld: {protection_detail}', None)
            production_disposition = f'Report would normally be withheld because source protection could not be verified: {protection_detail}'
        evidence = self.db.incident_evidence(str(incident['incident_uuid']))
        sites = self.db.incident_sites(str(incident['incident_uuid']))
        network_evidence = self.db.incident_network_evidence(str(incident['incident_uuid']), int(self.config['network_reporting']['max_tuple_evidence']))
        hosts = self._report_target_hosts(evidence, network_evidence)
        observed_destinations = [self._report_value(row, 'destination_ip') for row in [*network_evidence, *evidence] if self._report_value(row, 'destination_ip')]
        resolution, public_targets = self._resolve_public_targets(hosts, observed_destinations)
        connections = self._report_connections(incident, evidence, network_evidence, resolution, public_targets)
        message = EmailMessage()
        message['From'] = str(settings['from'])
        message['To'] = ', '.join(recipients)
        if not test_mode and str(settings.get('admin_copy', '')).strip():
            message['Bcc'] = str(settings['admin_copy']).strip()
        generated = utc_now()
        message['Date'] = email.utils.format_datetime(generated)
        message_id = email.utils.make_msgid(domain=str(settings['message_id_domain']))
        message['Message-ID'] = message_id
        test_label = ' TEST' if test_mode else ''
        rule_id = str(incident['rule_id'])
        if rule_id.startswith('sshd-'):
            activity = 'Automated OpenSSH authentication attacks'
        elif rule_id.startswith('mail-'):
            activity = 'Automated mail (IMAP/SMTP AUTH) credential attacks'
        elif rule_id.startswith('nginx-'):
            activity = 'Automated hostile web probing and exploit scanning'
        else:
            activity = 'Automated WordPress credential spraying'
        message['Subject'] = f"{settings['subject_prefix']}{test_label} {activity} from {incident['source_ip']}"
        source_ip = str(incident['source_ip'])
        reverse_dns = self._source_reverse_dns(source_ip)
        metadata_rows = [self._report_metadata(row) for row in evidence]
        statuses = self._count_values([item.get('http_status') for item in connections if item.get('http_status') is not None])
        categories = self._count_values([metadata.get('probe_category') for metadata in metadata_rows])
        targets = self._count_values([item.get('request_uri') for item in connections])
        agents = self._count_values([item.get('user_agent') or '-' for item in connections])
        total_requests = max(int(incident['event_count']), len(connections))
        count_4xx = sum((1 for item in connections if isinstance(item.get('http_status'), int) and 400 <= int(item['http_status']) <= 499))
        count_5xx = sum((1 for item in connections if isinstance(item.get('http_status'), int) and 500 <= int(item['http_status']) <= 599))
        body: list[str] = []
        if test_mode:
            body.extend(['*** TEST MODE ***', 'This report was sent only to the configured recipient override.', 'No provider abuse contact or administrative Bcc recipient received it.', f'Production disposition: {production_disposition}'])
            enrichment_error = clean_optional(enrichment.get('_test_enrichment_error'), 1000)
            if enrichment_error:
                body.append(f'Enrichment note: {enrichment_error}')
            body.extend(['*** TEST MODE ***', ''])
        body.extend(['Hello,', ''])
        if rule_id.startswith('nginx-'):
            opening = 'I operate the affected web service(s) listed below. The source IP generated automated exploit-scanning traffic against my server, including requests for WordPress backdoor paths, plugin/theme PHP probes, sensitive configuration files, command-style REST probes, and/or other hostile web requests.'
        elif rule_id.startswith('sshd-'):
            opening = 'I operate the affected SSH service listed below. The source IP generated automated authentication attacks against my server.'
        elif rule_id.startswith('mail-'):
            opening = 'I operate the affected mail service listed below. The source IP took part in a distributed, automated password-guessing campaign against mail (IMAP/POP3/SMTP AUTH) accounts on my server.'
        else:
            opening = 'I operate the affected WordPress service(s) listed below. The source IP generated automated credential attacks against my server.'
        attach_xarf = bool(settings.get('attach_xarf', True))
        body.extend([opening, '', 'Please investigate this host/customer and take appropriate action.', '', f'Source IP: {source_ip}', f"Affected site(s): {(', '.join(hosts or sites) if hosts or sites else 'unknown')}", f"Observed timeframe (UTC): {incident['first_seen']} through {incident['last_seen']}", f'Reverse DNS: {reverse_dns}', '', 'Connection details:'])
        if connections:
            for count, connection in enumerate(connections, 1):
                source = self._format_endpoint(connection.get('source_ip'), connection.get('source_port'))
                destination = self._format_endpoint(connection.get('public_destination_ip'), connection.get('destination_port'))
                details = [f'src={source}', f'dst={destination}']
                observed = connection.get('observed_destination_ip')
                if observed and observed != connection.get('public_destination_ip'):
                    details.append('observed_dst=' + self._format_endpoint(observed, connection.get('destination_port')))
                if connection.get('host'):
                    details.append(f"host={connection['host']}")
                if connection.get('scheme'):
                    details.append(f"scheme={connection['scheme']}")
                if connection.get('transport_protocol'):
                    details.append(f"transport={connection['transport_protocol']}")
                body.append(f'  {count:>3}  ' + ' '.join(details))
        else:
            body.append('  (source/destination tuple unavailable)')
        body.extend(['', 'Public target IP resolution:'])
        if resolution:
            for host in sorted((key for key in resolution if not key.startswith('('))):
                record = resolution[host]
                body.append(f'  {host}')
                body.append('    A:    ' + (', '.join(record.get('A', [])) or '(none)'))
                body.append('    AAAA: ' + (', '.join(record.get('AAAA', [])) or '(none)'))
        elif public_targets:
            body.append('  Configured target IPs: ' + ', '.join(public_targets))
        else:
            body.append('  (no public target IP could be determined)')
        body.extend(['', 'Summary:', f'  Total matched/related requests: {total_requests}', f"  Suspicious requests:           {incident['event_count']}", f'  5xx responses:                 {count_5xx}', f'  4xx responses:                 {count_4xx}', f'  Distinct request targets:      {len(targets)}', '', 'Status counts:'])
        body.extend([f'  {status}: {count}' for status, count in statuses] or ['  (unavailable)'])
        body.extend(['', 'Suspicious categories:'])
        body.extend([f'  {category}: {count}' for category, count in categories] or ['  (unavailable)'])
        body.extend(['', 'Top request targets:'])
        body.extend([f'  {count:>5}  {target}' for target, count in targets[:20]] or ['  (unavailable)'])
        body.extend(['', 'User-Agent strings:'])
        body.extend([f'  {count:>5}  {agent}' for agent, count in agents[:20]] or ['  (unavailable)'])
        network_name = clean_optional(enrichment.get('network_name'), 255) or 'unknown'
        asn = incident['asn'] or enrichment.get('asn') or 'unknown'
        asn_holder = clean_optional(incident['asn_holder'] or enrichment.get('asn_holder'), 255) or 'unknown'
        body.extend(['', 'ASN / network lookup:', f'  AS:              {asn}', f"  Registered CIDR: {incident['registered_cidr'] or enrichment.get('network_cidr') or 'unknown'}", f'  Network name:    {network_name}', f'  AS holder:       {asn_holder}', '', 'WHOIS/RDAP abuse contact evidence:', f"  Abuse email(s):  {', '.join(enrichment.get('abuse_emails', [])) or '(none found)'}"])
        raw_enrichment = enrichment.get('raw')
        if isinstance(raw_enrichment, Mapping):
            rdap = raw_enrichment.get('rdap')
            if isinstance(rdap, Mapping):
                body.append(f"  Registry handle: {clean_optional(rdap.get('handle'), 255) or 'unknown'}")
                remarks = rdap.get('remarks')
                if isinstance(remarks, list):
                    descriptions: list[str] = []
                    for remark in remarks:
                        if not isinstance(remark, Mapping):
                            continue
                        value = remark.get('description')
                        if isinstance(value, list):
                            descriptions.extend((item for item in (clean_optional(part, 500) for part in value) if item))
                    for description in descriptions[:5]:
                        body.append(f'  Comment: {description}')
        evidence_lines = [self._normalized_evidence_line(item) for item in connections]
        body.extend(['', 'Sanitized request evidence (normalized from stored event data):', *evidence_lines[:int(settings.get('xarf_max_evidence_lines', 20))], '', 'No passwords, cookies, email addresses, or targeted usernames are included in this report.'])
        if attach_xarf:
            body.append('A machine-readable XARF JSON report is attached as xarf.json.')
        operator_contact = clean_optional(settings.get('operator_contact'), 254)
        if operator_contact:
            body.append(f'Operator contact: {operator_contact}')
        message.set_content('\n'.join(body) + '\n')
        if attach_xarf:
            xarf = self._xarf_attachment(incident, enrichment, activity, connections, hosts or sites, generated, evidence_lines, public_targets)
            message.add_attachment(json.dumps(xarf, indent=2, sort_keys=True, ensure_ascii=False).encode('utf-8'), maintype='application', subtype='json', filename='xarf.json')
        try:
            result = subprocess.run(sendmail_argv(settings['sendmail_path'], settings.get('from')), input=message.as_bytes(), capture_output=True, timeout=int(settings['send_timeout_seconds']), check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ('failed', f'sendmail failed: {exc}', message_id)
        if result.returncode != 0:
            detail = clean_optional(result.stderr.decode('utf-8', 'replace'), 1000) or f'sendmail exited {result.returncode}'
            return ('failed', detail, message_id)
        detail = f"Report sent to {', '.join(recipients)}"
        if test_mode:
            detail += f'; test bypass: {production_disposition}'
        return ('sent', detail, message_id)


def stat_is_regular(mode: int) -> bool:
    return stat.S_ISREG(mode)


def ripe_value(payload: Mapping[str, Any], key: str) -> Any:
    data = payload.get("data")
    return data.get(key) if isinstance(data, dict) else None


def ripe_asn_details(payload: Mapping[str, Any]) -> tuple[int | None, str | None]:
    data = payload.get("data")
    if not isinstance(data, dict):
        return None, None
    holder = clean_optional(data.get("holder"), 255)
    values = data.get("asns")
    candidates = values if isinstance(values, list) else [values]
    for item in candidates:
        if isinstance(item, dict):
            raw_asn = item.get("asn", item.get("number"))
            item_holder = clean_optional(item.get("holder"), 255) or holder
        else:
            raw_asn = item
            item_holder = holder
        if raw_asn in (None, ""):
            continue
        try:
            return int(raw_asn), item_holder
        except (TypeError, ValueError):
            continue
    return None, holder


def rdap_network(payload: Mapping[str, Any]) -> str | None:
    start = payload.get("startAddress")
    end = payload.get("endAddress")
    if not isinstance(start, str) or not isinstance(end, str):
        return None
    try:
        networks = list(ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end)))
    except ValueError:
        return None
    return str(networks[0]) if len(networks) == 1 else None


REGISTRY_ABUSE_EMAILS = {
    "abuse@ripe.net", "abuse@arin.net", "abuse@apnic.net",
    "abuse@lacnic.net", "abuse@afrinic.net", "cert@cert.br",
    "search-apnic-not-arin@apnic.net",
}
REGISTRY_EMAIL_DOMAINS = {"ripe.net", "arin.net", "apnic.net", "lacnic.net", "afrinic.net"}


def usable_abuse_email(address: str) -> bool:
    value = address.strip().lower().strip("'\"<>.,;()[]")
    if not valid_email_header(value):
        return False
    if value in REGISTRY_ABUSE_EMAILS:
        return False
    domain = value.rsplit("@", 1)[-1]
    if domain in REGISTRY_EMAIL_DOMAINS:
        return False
    if value.startswith(("search-apnic-", "nobody@", "hostmaster@")):
        return False
    return True


def extract_abuse_emails(payload: Mapping[str, Any]) -> set[str]:
    found: set[str] = set()
    visited: set[int] = set()

    def walk(value: Any, inherited_abuse: bool = False) -> None:
        if isinstance(value, dict):
            identity = id(value)
            if identity in visited:
                return
            visited.add(identity)
            roles = value.get("roles")
            is_abuse = inherited_abuse or (
                isinstance(roles, list) and any(str(role).lower() == "abuse" for role in roles)
            )
            vcard = value.get("vcardArray")
            if is_abuse and isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for field in vcard[1]:
                    if isinstance(field, list) and len(field) >= 4 and str(field[0]).lower() == "email":
                        address = str(field[3]).strip().lower()
                        if usable_abuse_email(address):
                            found.add(address)
            for child in value.values():
                walk(child, is_abuse)
        elif isinstance(value, list):
            for child in value:
                walk(child, inherited_abuse)

    walk(payload)
    return found


def configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def status_output(collector: Collector) -> dict[str, Any]:
    state_path = protection_state_path(collector.config)
    try:
        protection_state = json.loads(
            state_path.read_text(encoding="utf-8")
        )
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        protection_state = {}
    return {
        "counts": collector.db.counts(),
        "node": collector.config["node"],
        "abuse_context": {
            "enabled": bool(collector.config["abuse_context"]["enabled"]),
            "incoming_globs": collector.config["abuse_context"]["incoming_globs"],
            "fallback_correlation_seconds": collector.config["abuse_context"]["fallback_correlation_seconds"],
        },
        "network_reporting": collector.config["network_reporting"],
        "report_batching": collector.config["report_batching"],
        "sshd_policy": collector.config["sshd_policy"],
        "web_policy": collector.config["web_policy"],
        "mail_account_policy": {
            key: value
            for key, value in collector.config["mail_account_policy"].items()
            if key not in {"protected_account_tokens", "protected_accounts_file", "privacy_key_file"}
        } | {
            "protected_accounts_configured": len(collector.protected_mail_accounts()),
        },
        "mail_account_campaigns": collector.db.mail_campaigns(50),
        "registration_abuse_policy": collector.config["registration_abuse_policy"],
        "registration_abuse_campaigns": collector.registration_abuse_campaigns()[:50],
        "wordpress_drop": collector.config["wordpress_drop"],
        "legacy_reporting": collector.config["legacy_reporting"],
        "crowdsec_enabled": bool(collector.config["crowdsec"]["enabled"]),
        "abuse_reporting_enabled": bool(collector.config["abuse_reporting"]["enabled"]),
        "abuse_reporting_guardrails": {
            key: collector.config["abuse_reporting"][key]
            for key in (
                "test_mode",
                "max_reports_per_run",
                "max_report_age_hours",
                "recipient_cooldown_minutes",
                "max_reports_per_recipient_per_day",
                "report_not_before_utc",
                "retry_backoff_minutes",
            )
        },
        "policy": collector.config["policy"],
        "recent_incidents": [dict(row) for row in collector.db.recent_incidents(20)],
        "recent_report_attempts": [dict(row) for row in collector.db.recent_report_attempts(20)],
        "network_candidates": collector.db.network_candidates(collector.config["policy"]),
        "network_cases": [dict(row) for row in collector.db.network_cases(100)],
        "local_address_protection": protection_state,
        "ban_sync": ban_sync_status(collector.config),
    }


def ban_sync_status(config: Mapping[str, Any]) -> dict[str, Any]:
    settings = config.get("ban_sync") or {}
    result: dict[str, Any] = {"enabled": bool(settings.get("enabled"))}
    if not settings.get("enabled"):
        return result
    path = Path(str(settings.get("store_db", "")))
    try:
        store = ban_sync.BanSyncStore(path, readonly=True)
    except (ban_sync.BanSyncError, sqlite3.Error) as exc:
        return result | {"status": "unavailable", "error": str(exc)}
    try:
        return result | {"status": "ok"} | store.summary()
    except sqlite3.Error as exc:
        return result | {"status": "unavailable", "error": str(exc)}
    finally:
        store.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Argent Sentinel host collector")
    parser.add_argument("--version", action="version", version=f"%(prog)s {APP_VERSION}")
    parser.add_argument("--config", default="/etc/argent-sentinel/collector.json")
    parser.add_argument("--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("run", help="Import batches, evaluate policy, and retry actions")
    sub.add_parser("status", help="Print collector state and CIDR candidates")
    sub.add_parser("network-list", help="Print network case records")
    sub.add_parser(
        "protection-state-refresh",
        help="Regenerate the effective local-address protection state",
    )
    sub.add_parser(
        "ban-sync-merge",
        help="Rebuild the cross-node effective ban set now (requires ban_sync.enabled)",
    )
    network_report = sub.add_parser("network-report", help="Send a manual network escalation/update report")
    network_report.add_argument("--cidr", required=True)
    network_report.add_argument("--type", default="network_escalation", choices=("network_escalation", "network_update"))
    network_set = sub.add_parser("network-set", help="Set a manual network-case status")
    network_set.add_argument("--cidr", required=True)
    network_set.add_argument(
        "--status", required=True,
        choices=("observing", "review", "escalation-review", "long-block-review", "blocked", "closed"),
    )
    network_set.add_argument("--note", default="")
    network_set.add_argument("--send-report", action="store_true", help="Send the provider escalation after marking blocked")
    legacy_import = sub.add_parser("legacy-import", help="Import legacy nginx-abuse .sent markers")
    legacy_import.add_argument("--state-dir", default="", help="Legacy marker directory")
    migrate = sub.add_parser("migrate", help="Back up and migrate the state database")
    migrate.add_argument("--backup-dir", default="", help="Optional directory for a consistent pre-migration backup")
    sub.add_parser("validate-config", help="Validate configuration and exit")
    mail_token = sub.add_parser(
        "mail-account-token",
        help="Read mailbox names on stdin and print protected-account tokens (plaintext is never stored)",
    )
    mail_token.add_argument("--node", default="", help="Agent node id (default: collector node.id)")
    mail_token.add_argument(
        "--privacy-key-file", default="",
        help="Agent privacy key (default: mail_account_policy.privacy_key_file)",
    )
    args = parser.parse_args(argv)
    configure_logging(args.verbose)
    try:
        config = load_config(Path(args.config))
        if args.command == "mail-account-token":
            key_path = Path(args.privacy_key_file or config["mail_account_policy"]["privacy_key_file"])
            secret = key_path.read_bytes()
            if len(secret) < 32:
                raise CollectorError("Mail privacy key must contain at least 32 bytes")
            node_id = args.node or str(config["node"]["id"])
            for line in sys.stdin.read().splitlines():
                account = line.strip()
                if not account or account.startswith("#"):
                    continue
                print(f"mail-{node_id}:account:{mail_privacy_token(secret, node_id, account)}")
            return 0
        if args.command == "validate-config":
            print(json.dumps({"status": "ok", "version": APP_VERSION}, indent=2))
            return 0
        if args.command == "migrate":
            state_path = Path(config["state_db"])
            lock_path = Path(config["lock_file"])
            if not args.backup_dir and schema_is_current(state_path):
                # Nothing to migrate: do not queue behind the dashboard
                # snapshot or another lock holder (ExecStartPre fast path).
                # An explicit --backup-dir (package configure) always takes
                # the locked path so the pre-migration backup is made.
                print(json.dumps({
                    "status": "ok",
                    "version": APP_VERSION,
                    "schema_version": SCHEMA_VERSION,
                    "database": str(state_path),
                    "backup": None,
                    "migrated": False,
                    "reason": "schema-current",
                }, indent=2, sort_keys=True))
                return 0
            with process_lock(
                lock_path, lock_wait_seconds(config), retry=lock_retry_policy(config)
            ):
                backup_path = None
                if args.backup_dir:
                    backup_path = backup_sqlite_database(state_path, Path(args.backup_dir))
                database = StateDB(state_path)
                try:
                    row = database.conn.execute(
                        "SELECT value FROM schema_meta WHERE key = 'schema_version'"
                    ).fetchone()
                    schema_version = int(row[0]) if row else SCHEMA_VERSION
                finally:
                    database.close()
            print(json.dumps({
                "status": "ok",
                "version": APP_VERSION,
                "schema_version": schema_version,
                "database": str(state_path),
                "backup": str(backup_path) if backup_path else None,
            }, indent=2, sort_keys=True))
            return 0
        if args.command == "protection-state-refresh":
            with process_lock(
                Path(config["lock_file"]), lock_wait_seconds(config),
                retry=lock_retry_policy(config),
            ):
                collector = Collector(config)
                try:
                    payload = collector.publish_effective_protection_state()
                finally:
                    collector.close()
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0
        if args.command == "ban-sync-merge":
            with process_lock(Path(config["lock_file"]), lock_wait_seconds(config)):
                collector = Collector(config)
                try:
                    payload = collector.run_ban_sync_merge(force=True)
                finally:
                    collector.close()
            print(json.dumps(payload, indent=2, sort_keys=True))
            return 0 if payload.get("status") in {"ok", "disabled"} else 1
        if args.command in {"status", "network-list", "network-set", "network-report", "legacy-import"}:
            collector = Collector(config)
            try:
                if args.command == "status":
                    print(json.dumps(status_output(collector), indent=2, sort_keys=True))
                elif args.command == "network-list":
                    collector.db.sync_network_cases(config["policy"])
                    print(json.dumps([dict(row) for row in collector.db.network_cases(500)], indent=2, sort_keys=True))
                elif args.command == "network-set":
                    collector.db.set_network_case(args.cidr, args.status, args.note)
                    result: dict[str, Any] = {
                        "network_cidr": str(ipaddress.ip_network(args.cidr, strict=False)),
                        "status": args.status,
                        "note": clean_optional(args.note, 2000),
                        "enforcement_changed": False,
                    }
                    send_report = bool(args.send_report) or (
                        args.status == "blocked"
                        and bool(config["network_reporting"].get("automatic_network_email"))
                    )
                    if send_report:
                        if args.status != "blocked":
                            raise CollectorError("--send-report requires --status blocked")
                        report_status, detail, message_id = collector.send_network_report(
                            args.cidr, "network_escalation"
                        )
                        result["report"] = {
                            "status": report_status, "detail": detail, "message_id": message_id
                        }
                    print(json.dumps(result, indent=2, sort_keys=True))
                elif args.command == "network-report":
                    status, detail, message_id = collector.send_network_report(args.cidr, args.type)
                    print(json.dumps({"status": status, "detail": detail, "message_id": message_id}, indent=2, sort_keys=True))
                    return 0 if status == "sent" else 1
                else:
                    state_dir = Path(args.state_dir or config["legacy_reporting"]["marker_state_dir"])
                    result = collector.db.import_legacy_markers(state_dir)
                    result["state_dir"] = str(state_dir)
                    print(json.dumps(result, indent=2, sort_keys=True))
            finally:
                collector.close()
            return 0
        lock_path = Path(config["lock_file"])
        with process_lock(lock_path, lock_wait_seconds(config)):
            collector = Collector(config)
            try:
                collector.run()
                print(json.dumps({"status": "ok", "version": APP_VERSION, "counts": collector.db.counts()}, sort_keys=True))
            finally:
                collector.close()
        return 0
    except CollectorError as exc:
        if (
            args.command == "run"
            and str(exc) == LOCK_BUSY_MESSAGE
        ):
            LOG.info("Collector cycle skipped because the shared lock is busy")
            print(json.dumps({
                "status": "skipped",
                "reason": "lock-busy",
                "version": APP_VERSION,
            }, sort_keys=True))
            return 0
        LOG.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
