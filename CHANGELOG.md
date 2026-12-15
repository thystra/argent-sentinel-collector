## 0.5.8.5 (unreleased — abuse-report envelope sender)

Not tagged, released or deployed. Approved for drafting by Alan on 15 Dec 2026
(11:10 AM ET).

### Fix: abuse reports set the envelope sender to `abuse_reporting.from`

- The three abuse-report sendmail calls ran `sendmail -t -oi` as root, so
  the envelope sender was the invoking user; on nidhoggur Postfix
  `smtp_generic_maps` rewrites `root@nidhoggur` to
  `postmaster@argentwolf.org`, and bounces went there instead of
  `abuse_reporting.from`.
- New shared helper `sendmail_argv(sendmail_path, abuse_reporting.from)` in
  `src/collector.py`, used by the collector incident report, the collector
  network escalation report and the hourly report batcher
  (`src/report_batcher.py`). When `from` is a single valid address the
  argv is `<sendmail> -f <from> -t -oi`; the address is its own argv
  element and no shell is involved.
- `from` counts as valid only when it is a single addr-spec: printable
  ASCII, no whitespace or control characters, a dot-atom local part, a dotted
  DNS domain, and at most 254 characters. Display names, angle brackets,
  comma-separated lists and non-ASCII are rejected.
- When `from` is missing or `null` the old argv is kept unchanged.
  When it is set but invalid (including empty) the old argv is kept and a
  WARNING is logged. The `From` header is unchanged.
- The daily review digest (`src/review_digest.py`, `send_digest`) now builds
  its sendmail argv with the same `sendmail_argv` helper and
  `abuse_reporting.from`, with the same valid, unset and invalid behaviour.
- Watchdog notifications (`/usr/bin/mail`) are unchanged.

### Rollback

- Reinstall `0.5.8.4-1` (all four packages in one APT transaction on
  nidhoggur; `common` and `agent` on hermod). No configuration or
  state changes.

## 0.5.8.4 (Dovecot watchdog, shared maintenance markers)

Released as tag `v0.5.8.4` at `830d7b98a67be3a8c6fd8e6002c3d821bf2ab81a`
(15 Dec 2026). PR #19. Approved for build by Alan on 15 Dec 2026
(9:03 AM ET), with the maintenance-marker and apt-hook design.

### Feature: Dovecot IMAP watchdog (`dovecot`)

- New module `src/watchdogs/dovecot.py` and packaged `config/watchdog.d/70-dovecot.json`,
  shipped **disabled**, `mode: "remediate"`, 60 s interval. The nidhoggur enable
  file example is `config/host-local/nidhoggur-22-dovecot.json.example` (copy to
  `/etc/argent-sentinel/watchdog.d/22-dovecot.json`).
- Checks without credentials, each bounded by a timeout: `dovecot.service`
  active; implicit-TLS `* OK` greeting from `127.0.0.1:993` within 10 s
  (certificate not verified on loopback by default, `tls_verify` to change);
  at least one `dovecot/auth -w` worker; no new
  `auth: Error: ... timed out after` journal lines since the saved cursor;
  imap-login count against `process_limit` as a warning only. No login and
  no `doveadm auth test`.
- First failure of an incident captures `incidents/dovecot/<stamp>.tar.gz`:
  ps, `doveadm process status`, `doveadm who`, ss, `systemctl status`, the
  journal tail and `/proc/<auth pid>/stack`.
- Remediate mode: after 3 consecutive failed checks, `doveadm reload` and
  re-check, then `systemctl restart dovecot` and re-check. At most one attempt
  per 30 min and 3 per 6 h (module state); beyond that a CRITICAL alert only.
- Alerts: administrators on every remediation and on recovery; emergency (SMS)
  recipients on every remediation too. Admin mail is delivered through Dovecot
  LMTP, so SMS is the channel that works while Dovecot is down.
- The watchdog systemd unit and sandbox are unchanged.

### Feature: shared planned-maintenance markers

- `assess_marker` / `load_marker` moved from `zfs_replication` into
  `src/watchdog_maintenance.py`; ZFS behaviour, file and 12 h default are
  unchanged (its tests pass unmodified).
- Dovecot marker `/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json`
  (`reason`, `created_by`, `expires_at`), `maintenance_marker_max_hours` 6.
  Expired, invalid, group/world-writable or over-long markers are ignored with
  a journal WARNING. Active and ignored markers (with the reason) appear in the
  status `details.maintenance_marker` / `public_details` for the dashboard and
  in the summary used by the daily report.
- While a valid marker is active only the reload and restart pause; checks,
  evidence and alerts continue, alerts say
  `remediation paused by maintenance marker (reason, by, until)`, and a
  failure lasting more than 15 min still pages SMS. Remediation and rate
  limits resume when the marker expires or is cleared.
- New `argent-sentinel-maint <watchdog> --for <dur> --reason <text>` /
  `--clear` / `--show` (`/usr/sbin`, common package); default 1 h, refuses more
  than the watchdog's maximum, writes `0644` atomically.
- New apt hook in the server package: `/etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint`
  (conffile; the package build now writes `DEBIAN/conffiles` for files under
  `/etc`) and `/usr/lib/argent-sentinel/apt-dovecot-maint`. `DPkg::Pre-Install-Pkgs`
  with VersionHelper protocol 3 sets a 30-minute marker only when a `dovecot-*`
  package is installed, upgraded or removed (`created_by` `unattended-upgrades`
  or `apt`, from the process ancestry); `DPkg::Post-Invoke` removes it only if
  the hook created it. It always exits 0 and logs to the journal
  (`argent-sentinel-maint` tag). An interrupted apt leaves the marker to expire
  on its TTL; plain `dpkg -i` runs no hooks (fall back to the 3-failure trigger
  or set the marker by hand). See `docs/watchdogs.md` for verification steps.
- The server postinst also creates `/var/lib/argent-sentinel/watchdogs/maintenance`.

### Rollback

- Reinstall `0.5.8.3-1` (all four packages in one APT transaction on
  nidhoggur; `common` and `agent` on hermod). dpkg keeps
  `/etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint` as an obsolete
  conffile after the downgrade; without the helper it only drains stdin and
  does nothing, and it can be deleted by hand. A marker file left in
  `/var/lib/argent-sentinel/watchdogs/maintenance/` is harmless.

## 0.5.8.3 (configurable timer enablement)

Released as tag `v0.5.8.3` at `e1fb336a66d8060a7264dc6baa076551c40ad58c`
(3 Dec 2026). PR #17, fixing issue #16.

### Feature: configure packaged systemd timers from Sentinel settings

- A `timers` object in `/etc/argent-sentinel/collector.json` sets enablement
  for every server timer (`collector`, `watchdog`, `dashboard-snapshot`,
  `report-batch`, `fail2ban-export`, `nginx-429-export`, `awstats`,
  `nginx-logrotate`, `review-digest`). The agent timer is set in
  `/etc/argent-sentinel/agent.json`. A missing object or key uses the packaged
  default, which is currently enabled for every timer. Each value must be a
  JSON boolean: `false` disables and stops the timer; `true` enables it and
  starts its schedule. Invalid values and unknown names fail `validate-config`
  and `argent-sentinel-timers`.
- `argent-sentinel-timers status` and `apply` inspect or apply the policy.
  Server and agent maintainer scripts use the same policy for preinst,
  configure, and unpack-abort recovery. A paused or previously active timer is
  restored only when the config still allows it. Local systemd masks are left
  in place.
- This closes issue #16: upgrading to 0.5.8.2 re-enabled
  `argent-sentinel-nginx-429-export.timer` on nidhoggur because the maintainer
  scripts enabled packaged timers unconditionally. IT Manager had to disable
  that timer again by hand (3 Dec 2026, 8:09 PM ET).

### Hard prerequisite before upgrading

- To keep the Nginx 429 exporter off, merge this into the existing
  `/etc/argent-sentinel/collector.json` **before** unpack or configure. Do not
  replace the file with only this object:

```json
{
  "timers": {
    "nginx-429-export": false
  }
}
```

- A prior `systemctl disable` alone is not enough. If the key is omitted,
  package `_finish` uses the default `true` and will enable and start the
  timer again. `collector.json` is not a dpkg conffile, so
  `--force-confold` does not protect it; the server `postinst` preserves an
  existing file and only adds wholly missing top-level keys. The string
  `"false"` is rejected. If the key is added only after the upgrade, run
  `sudo argent-sentinel-timers apply`.

### Rollback

- Reinstall `0.5.8.2-1` (all four packages in one APT transaction on
  nidhoggur; `common` and `agent` on hermod).

## 0.5.8.2 (collector lock retry, timer pause, timer re-arm)

Released as tag `v0.5.8.2` at `18b138e591438867b577236e0578d2720cb4fe46`
(3 Dec 2026). That tag also includes PRs #11, #12 and #15, which are not
described in this section.

Fixes found rolling 0.5.8.1 out on nidhoggur (2026-12-03).

### Fix: collector lock still lost to a long dashboard snapshot

- During the 0.5.8.1 install the server `postinst` waited 45 s for
  `/run/argent-sentinel/collector.lock`, lost it to
  `argent-sentinel-dashboard-snapshot` and left `argent-sentinel-server`
  half-configured (collector timer and API down). At 5:05 PM the
  `argent-sentinel-report-batch` `ExecStartPre` `migrate` waited 45 s, exited 1
  with "Another collector process is already running" while the snapshot held
  the lock for about 52 s (26.6 s CPU), and no reports were sent.
- `migrate` now first does a lock-free, read-only check
  (`schema_is_current()`, SQLite `mode=ro`). When the database's
  `schema_version` and the new `schema_app_version` stamp (written by
  `StateDB.install()`) both match this build it prints
  `"migrated": false, "reason": "schema-current"` and exits 0 without taking
  the collector lock. A `migrate --backup-dir` (the package `postinst`) always
  takes the locked path so the pre-migration backup is still made. Any other state (no database, an
  older release's database, a different version, any SQLite error) falls back
  to the previous locked migration, so the first `migrate` after every package
  upgrade still migrates and backs up as before.
- New config keys `lock_retry_attempts` (default 2, 0–10) and
  `lock_retry_backoff_seconds` (default 15, 0–120). After a full
  `lock_wait_seconds` wait expires, `migrate`, `protection-state-refresh` and
  `argent-sentinel-report-batch` sleep the backoff (doubling each retry, capped
  at 120 s) and wait again, up to `lock_retry_attempts` more times, so the
  default tolerates a holder of roughly 45 + 15 + 45 + 30 + 45 = 180 s. A holder
  that outlasts every attempt still produces the same error and exit 1.
  `lock_wait_seconds: 0` still means fail fast and ignores the retry keys.
  `run` and `ban-sync-merge` are unchanged (`run` still reports `lock-busy`).
- `argent-sentinel-server` `preinst` now also stops the dashboard-snapshot and
  report-batch timers (as well as the collector timer) and records which of
  the three were active in `/run/argent-sentinel-paused-timers`. `postinst`
  pauses all three for the whole configure step, waits up to 120 s for an
  in-flight collector, snapshot or report batch (it stops the first two after
  that, never a report batch), and restores exactly the timers that were
  active from an `EXIT` trap, including when configuration fails and in
  `abort-upgrade`/`abort-remove`/`abort-deconfigure`.

### Fix: monotonic timers dead after boot (issue #13)

- The every-minute timers used `OnBootSec` plus `OnUnitActiveSec`. If
  `OnBootSec` had passed without a run and the service had not run since boot,
  `OnUnitActiveSec` had no reference point and the timer sat
  `active (elapsed)` with no NEXT; restarting the timer did not help.
  `argent-sentinel-collector`, `-agent`, `-watchdog` and `-fail2ban-export`
  now use `OnActiveSec=1min` (relative to the timer becoming active) instead of
  `OnBootSec=2min`; `-dashboard-snapshot` (45 s), `-nginx-429-export` (90 s) and
  `-awstats` (5 min) get the same change with their existing delays. A timer
  restart, or a start after boot, now always schedules a first run. Calendar
  timers (`report-batch`, `review-digest`, `nginx-logrotate`) are unchanged.
  Fixes #13.

### Rollback

- Reinstall `0.5.8.1-1` (all four packages in one APT transaction on
  nidhoggur; `common` and `agent` on hermod). The new config keys are ignored
  by 0.5.8.1. To get the old lock behaviour without a rollback, set
  `lock_wait_seconds: 0`.
- A runtime database stamped `schema_app_version` 0.5.8.2 is compatible with
  0.5.8.1.

## 0.5.8.1 (unreleased — collector lock wait)

### Fix: collector lock contention (nidhoggur ExecStartPre migrate failures)

- `process_lock()` now waits up to `lock_wait_seconds` (new top-level config
  key, default 45, range 0–600, `0` = historical fail-fast) for the shared
  `/run/argent-sentinel/collector.lock` instead of failing on the first
  `EWOULDBLOCK`. Used by `migrate`, `run`, `protection-state-refresh`,
  `ban-sync-merge` and `argent-sentinel-report-batch`.
- Root cause (confirmed on nidhoggur, 2026-11-17..19): all 562 failed
  collector/report-batch starts in that window overlapped another lock holder;
  538 of 548 collector failures overlapped `argent-sentinel-dashboard-snapshot`
  (shared lock for ~10–15 s every minute). `migrate` (the collector and
  report-batch `ExecStartPre`) took `LOCK_EX|LOCK_NB` and exited 1 with
  "Another collector process is already running", failing the unit before
  `ExecStart`. Manual runs succeeded because nothing else held the lock.
- A holder that stays busy past the bound still produces the same error and a
  non-zero exit (and `run` still reports `skipped`/`lock-busy`), so a stuck
  holder stays visible. No systemd sandbox, timer or unit change.
- Investigation notes: `docs/collector-lock-contention.md`.
- Rollback: set `lock_wait_seconds: 0` for the old fail-fast behaviour, or
  reinstall `0.5.8.0-1`. PR #9's body named `0.5.7.0-1` by mistake; the
  correct rollback package is `0.5.8.0-1`. This release does not include
  the in-progress recovered-SMS / zfs_replication work.

## 0.5.8.0 (unreleased — cross-node ban sync)

Disabled by default; the agent apply step is dry-run by default. Design:
`docs/cross-node-ban-sync.md`.

### Upstream (agent → central)

- New transport kind `decisions`: the agent reports its current CrowdSec
  decisions (origins `crowdsec`/`cscli`, scopes `Ip`/`Range`, `--limit 0`)
  and current fail2ban bans from all jails (read-only SQLite) as a full
  snapshot over the existing mTLS envelope (UUID + SHA-256 dedupe). Reports
  are staged only when their digest changes or after
  `upstream.heartbeat_seconds` (900). Synced decisions (reason prefix
  `argent-sentinel:`) are never reported (loop prevention); collector bans
  (`argent-sentinel/<rule>`) are reported like any local ban; CAPI/lists are
  never reported.
- Every host is an ordinary node, including the central host: nidhoggur's
  own agent reports its bans and pulls the merged list.
- `nodes.d` must list the new `decisions` service; `node_id` in the payload
  must equal the certificate CN.

### Central merge (collector)

- New store `/var/lib/argent-sentinel/server/ban-sync.sqlite3` (own schema
  v1, created on demand; collector schema unchanged). Each collector run
  (throttled to `refresh_seconds`) imports node reports only (no central
  direct read; sync-marker decisions dropped at intake), filters against
  `trusted_cidrs`, `enforcement_protection` (static + dynamic), every node's
  protection inventory and `ban_sync.protected_cidrs`, drops non-global
  targets and ranges broader than /24 (IPv4) or /48 (IPv6), caps expiry at
  `max_duration_seconds` (default 30 days / 720 h; permanent fail2ban bans
  take the cap) from the decision start, and
  reconciles a monotonic-`seq` effective set with tombstones. Fails closed
  when the dynamic protection state is stale.
- New `argent-sentinel ban-sync-merge`; `status` gains `ban_sync`.

### Downstream API

- `GET /v1/decisions?cursor=N` (mTLS, CN + `decisions` service): snapshot
  (`reset: true`) or delta (`upserts`/`removals`) with `snapshot_sha256` over
  the node's canonical view; a node never receives a ban it itself reports.
  Responses carry an Ed25519 detached signature (OpenSSL) over the digest,
  cursor pair, node, set id, time and delta body when
  `/etc/argent-sentinel/ban-sync/signing.key` (0600) exists; new
  `argent-sentinel-api ban-sync-keygen`; `require_signing` refuses unsigned
  service. 404 when
  `server-api.json` `ban_sync.enabled` is false. Nginx examples gain
  `location = /v1/decisions`.

### Apply (agent)

- Every `apply.interval_minutes` (5) within `argent-sentinel-agent run`, or
  `argent-sentinel-agent ban-sync [--force]`: verify the signature when
  `apply.signing_public_key_files` pins a key (required then; optional while
  unpinned; bound to node, requested cursor, freshness and no rollback;
  failure rejects the response, applies nothing and is counted in status),
  verify the digest (full resync
  on mismatch), re-check own interface addresses, the local protection
  inventory (fail closed if unavailable), `apply.local_allowlist` and CrowdSec
  allowlists, then `cscli decisions add --ip|--range X --duration <remaining>s
  --reason 'argent-sentinel:<origin_node>:<reason>' --type ban`. Removals
  delete by decision id only decisions whose reason starts with
  `argent-sentinel:`. Idempotent via `apply.state_file` (cursor, mirror,
  applied set). Nothing is done when CrowdSec is absent or `dry_run` is true
  (default); the dry-run `would_apply` list is kept in the state file.
- `argent-sentinel-agent status` gains `ban_sync` (last pull, applied,
  removed, skipped by protection, would-apply, signature status/failures).
- Example configs list hermod `134.199.206.240/32` and home
  `108.226.59.220/32` in `ban_sync.protected_cidrs` and
  `apply.local_allowlist`.

### Observability

- Collector publishes sanitized `ban-sync-status.json`; dashboard Networks
  page gains *Cross-node ban sync* (per-node last pull, lag, cursor behind);
  Overview card *Ban-sync nodes lagging*.
- New watchdog `30-ban_sync_lag` (disabled, observe): critical when an
  expected node has not pulled for 30 minutes.

## 0.5.7.0 (unreleased — mail account existence + Postfix mail.log tail)

### Ingest classification (agent)

- Every `mail_auth_failed` event now carries `account_exists` (`true` /
  `false` / `null`), `failure_reason` (`bad_password` / `unknown_user` /
  `unknown`), and `account_lookup` (`doveadm`, `auth-userdb`, `cache`,
  `auth_verbose`, or `null`). `account_class` follows the OpenSSH convention:
  `known` / `invalid`, with `submitted` kept for unresolved existence and
  `empty` / `unresolved` unchanged.
- New `mail.account_lookup` (enabled by default): node-local `doveadm user`
  (default) or Dovecot auth-userdb socket lookup, 2 s timeout, works for both
  Dovecot and Postfix SASL without `auth_verbose`. Positive/negative/error
  TTLs 600/300/60 s, at most 200 lookups per run and 5000 cache entries. The
  cache (`/var/lib/argent-sentinel/agent/mail-account-cache.json`, 0600) is
  keyed by HMAC in a separate `mail-lookup` domain; no plaintext names. Unsafe
  names (masks, options, control characters) are never looked up. Lookup
  failures yield `null`.
- Fallback: with `auth_verbose = yes`, Dovecot `auth:`/`auth-worker` lines
  (`unknown user`, `password mismatch`) are correlated in memory by session id
  or (account, source IP). `auth_verbose_passwords` is never required.

### Postfix coverage (agent)

- New `mail.log_files` (default `/var/log/mail.log`, component `postfix`)
  tails syslog-format files (Postfix `maillog_file` and rsyslog RFC 3339) with
  a durable dev/inode/offset cursor (`mail.log_cursor_file`), handling rename
  and copytruncate rotation, partial lines, and a 16 MiB per-run budget.
  Postfix with `maillog_file` never reaches journald, so 0.5.6.x missed all
  Postfix SASL failures on such hosts.
- Journald rows for a component covered by an existing, readable file are
  dropped, so `postfix@-.service` can stay in `mail.units` (journald-only
  Postfix hosts) without double counting.

### Policy (collector)

- Known-account slow-burn now uses only events whose `account_exists` is true
  or unknown (unknown = unchanged behaviour). Thresholds unchanged; protected
  mailboxes stricter as before.
- New per-source-IP rule `mail-account-probe` for failures against
  nonexistent accounts: `probe_distinct_accounts` 5, `probe_failure_threshold`
  5, `probe_window_seconds` 86400, `probe_ban_duration` 72h,
  `probe_review_distinct_accounts` 3, `probe_enabled` true. Separate CrowdSec
  gate `probe_crowdsec_enforcement` (default **false**) and
  `probe_abuse_reporting_enabled` (default false).
- `mail_account_campaigns` gains `campaign_kind` (`known` / `unresolved` /
  `probe` / `mixed`), `source_ip`, `distinct_accounts`, `known_failures`,
  `probe_failures` (added with `ensure_column`; no manual migration).
  Listings put known-account campaigns first.

### Dashboard and digest

- `/mail`: Exists and Reason columns on recent failures, Valid mailbox /
  Nonexistent columns on failures by source, campaign Kind labels ("Valid
  mailbox attack", "Account probing"), a failure split (valid / nonexistent /
  unknown), and probe thresholds. Overview gains "Valid mailbox failures" and
  "Nonexistent-account probes" cards.
- The review digest opens with aggregate per-kind mail counts, valid-mailbox
  attacks first; campaign entries show their kind. No per-event existence.

### Privacy

- Server responses are untouched (uniform failure + `auth_failure_delay`).
- `account_exists`, `failure_reason`, `account_class`, and `account_lookup`
  are stripped from abuse-report/XARF metadata; CrowdSec decisions carry only
  IP, duration, and reason prefix/rule.

## 0.5.6.1 (unreleased — mail incident-monitor / dry-run safety)

- Add `mail_account_policy.crowdsec_enforcement` (default `false`, validated
  boolean). `apply_decision()` now gates `mail-account-slow-burn` and
  `mail-protected-account-slow-burn` the same way as registration abuse: a
  CrowdSec decision is only issued when both the global `crowdsec.enabled` and
  `mail_account_policy.crowdsec_enforcement` are true; otherwise the incident is
  recorded with decision status `dry-run`.
- With `crowdsec_enforcement: false`, `mail_account_policy.enabled: true` is a
  safe dry-run / incident monitor **even when global `crowdsec.enabled` is
  true**; other policies keep enforcing. In 0.5.6.0 there was no such gate, so
  enabling the mail policy with global CrowdSec on issued real bans.
- New mail incidents log `enforcement=on|dry-run`.
- Dashboard: new **Mail** page (`/mail`, nav link; also embedded in
  `/incidents` under `#mail`) with the mail policy state (disabled / dry-run
  (incident monitor only) / on) and thresholds, slow-burn campaigns
  (`#mail-campaigns`, now with protocols and sample IPs), failures grouped by
  source IP/node/protocol (`#mail-auth-failures`), and individual recent
  failures (`#mail-recent-failures`: time, source IP, node, protocol, port,
  mechanism, account class, export-safe campaign id). Account names and HMAC
  tokens are never shown. The Overview "Mail auth failures" card now links to
  `/mail`; previously it linked to plain `/incidents`, which shows nothing mail
  specific until the policy produces incidents or campaigns. "Registration
  abuse events" now links to `/incidents#registration-abuse`.
- Snapshot gains `mail_auth_failures` (grouped), `recent_mail_auth_failures`
  (individual events; no `account_key`, allowlisted metadata only), and
  `mail_account_policy` (state and thresholds; protected tokens, file path,
  and privacy key path are excluded, only counts/booleans).
- No schema migration; existing `collector.json` files without the new key
  default to dry-run for mail.

## 0.5.6.0 (unreleased — release candidate, not deployed)

- Add observe-only mail authentication ingest as one agent/batch service,
  `mail`, covering Dovecot login processes (IMAP, POP3, ManageSieve,
  Submission) and Postfix smtpd SASL failures. A single journald reader follows
  `dovecot.service` and `postfix@-.service` with one durable cursor
  (`/var/lib/argent-sentinel/agent/mail.cursor`). Disabled by default.
- Emit `event_type: mail_auth_failed` events with source/destination tuple,
  protocol, mechanism, attempt count, and account class. Only high-confidence
  summary lines are counted, so one failed connection is one event.
- Pseudonymise mailbox/account names with the existing agent HMAC privacy key in
  a separate `mail` domain, so one mailbox shares a token across IMAP and SMTP
  AUTH without colliding with OpenSSH tokens. Raw account names and SASL
  challenge text are never exported.
- Accept the `mail` service in the ingestion API and collector batch allowlist;
  nodes must list `mail` in `nodes.d/NODE.json` `services`. No collector policy
  evaluates `mail_auth_failed`: no incidents, CrowdSec decisions, abuse
  reports, or prefix proposals are produced from mail events in this release.
- Add `--mail` to `argent-sentinel-configure-agent` and document the format in
  `docs/mail-auth-events.md`.

### Mail account slow-burn policy (PR2, same unreleased 0.5.6.0)

- Add collector `mail_account_policy` for `mail` / `mail_auth_failed`, keyed on
  the HMAC **target-account token** across many source IPs (unlike the
  WordPress site + source-IP persistent policy). When one account sees ≥ N
  failures from ≥ M distinct IPs inside the window, each participating IP with
  ≥ `min_failures_per_ip` failures gets its own per-IP incident and CrowdSec
  decision. Rules: `mail-account-slow-burn` and
  `mail-protected-account-slow-burn`.
- Defaults (disabled): 24 h window, N=10, M=5, 2 failures per banned IP,
  protected mailboxes N=6/M=3, per-IP `ban_duration` 168 h, provider reporting
  suppressed. Distinct-IP thresholds below 2 are rejected (single-source
  brute force stays fail2ban's job; fail2ban is unchanged).
- Record per-account campaigns (`mail_account_campaigns` table, export-safe
  `campaign_id`) with review-only bounded prefix proposals and cached-ASN
  groups in `status`, the dashboard snapshot/Incidents page, and the daily
  review digest. No range, ASN, or country decision is ever automatic.
- Protected mailboxes are configured only on the collector host, as
  precomputed tokens (`protected_account_tokens`, from the new
  `argent-sentinel mail-account-token` stdin helper) or a root-only 0600
  `protected_accounts_file` hashed at runtime in the same `mail` HMAC domain as
  ingest. Validation rejects plaintext addresses in tokens or labels.
- XARF/email reports for mail incidents reuse `login_attack` /
  `credential_attack` with `service:mail`; report batching and the reporting
  view gain a `mail` family. Account tokens and names are never exported.
- Add `tests/test_v0560_mail_slowburn.py`.

### Access Guard registration-abuse policy (PR4, same unreleased 0.5.6.0)

- Add collector `registration_abuse_policy` for ArgentWolf Access Guard
  `registration_abuse` events carried in ordinary `wordpress` batches (connector
  0.2.6 handoff or Access Guard direct drop). Ingest stays site agnostic: every
  `drop/wordpress/<site>/incoming` is read and there is no site allowlist.
- Per source IP across all sites in a 24 h window, qualifying events are
  `denied` with Access Guard score ≥ `min_score` (6.0) and confidence in
  `accepted_confidences` (high, medium). Rules:
  `wordpress-registration-abuse` (≥ 3 qualifying events, or qualifying events
  on ≥ 2 sites) and `wordpress-registration-abuse-high-confidence` (≥ 2 events
  with confidence high and score ≥ 9.0). `observed` events are context only.
  Incidents are cross-site (`site_id` NULL) with provider reporting suppressed.
- CrowdSec is operator-gated: disabled policy by default, and when enabled
  decisions stay `dry-run` until `registration_abuse_policy.crowdsec_enforcement`
  is true in addition to the global `crowdsec.enabled`. Decisions are per IP
  (`ban_duration` 168 h); no country, ASN, or range automatic bans.
- Review-only fingerprint campaigns (`registration_abuse_campaigns` in
  `status`) group events by Access Guard `fingerprint_signature` with bounded
  prefix proposals and cached-ASN groups.
- Add `wordpress_drop.site_mismatch` (`warn` default, or `reject`) comparing the
  drop directory name with batch `source.site_id`.
- XARF tags for the new rules use `attack:registration-abuse`.
- fail2ban and the existing WordPress login policies are unchanged.
- Add `docs/registration-abuse-policy.md` and
  `tests/test_v0560_registration_abuse.py`.

### Dashboard and digest visibility for mail and registration abuse (same unreleased 0.5.6.0)

- Surface Access Guard `registration_abuse_campaigns` (previously `status`
  only) in the dashboard snapshot, a new "Access Guard registration-abuse
  campaigns" section on the Incidents page, and the daily review digest:
  fingerprint prefix, sites, status, events/denied, distinct IPs, sample IPs,
  top rule IDs, review-only prefix proposals and cached-ASN groups. The section
  states the policy state (disabled, or enabled with per-IP CrowdSec `dry-run`
  vs `on`) and that no range, ASN, or country ban is automatic.
- The snapshot and digest compute campaigns through a new read-only collector
  helper (`read_registration_abuse_campaigns`) over the `mode=ro` connection,
  sharing the exact grouping code `status` uses; `trusted_cidrs` are excluded
  and no network lookups are made. Snapshot JSON gains
  `registration_abuse_policy` (enabled, crowdsec_enforcement, window_seconds)
  and `registration_abuse_campaigns`.
- Add overview counts and cards for lookback-window `mail_auth_failed` events
  ("Mail auth failures") and `registration_abuse` events ("Registration abuse
  events"), plus `overview.registration_abuse_campaigns`.
- `packaging/build_debs.py` now also runs
  `tests/test_v0560_registration_abuse.py` and the new
  `tests/test_v0560_dashboard_registration.py` when tests are not skipped.

## 0.5.5.1
### Debian revision 0.5.5.1-2

- Do not execute the PHP-FPM event-mechanism configuration probe when the
  operator accepts any mechanism. The hardened watchdog service cannot open the
  PHP-FPM main and pool log paths under `ProtectSystem=strict`, and a diagnostic
  probe must not make otherwise healthy service checks fail.
- Preserve explicit event-mechanism enforcement. A failed or indeterminate
  enforced probe remains a warning, and private status records include bounded
  return-code, timeout, and stderr-tail diagnostics.
- Retain observe-only PHP-FPM behavior and the hardened systemd filesystem
  boundary; no PHP-FPM or Sentinel service recovery behavior is added.


- Discover the active versioned PHP-FPM systemd service instead of assuming
  PHP 8.5, and derive the matching command, log path, and process name.
- Preserve explicit operator overrides for the PHP-FPM service, command, log,
  process name, and expected event mechanism.
- Scope zombie detection to direct children of the selected PHP-FPM master and
  version rather than counting unrelated PHP-FPM processes system-wide.
- Rebase incremental log analysis when either the positive master PID or the
  selected PHP-FPM target changes, preventing cross-version shutdown churn from
  contaminating the replacement epoch.
- Treat the event mechanism as diagnostic unless an operator explicitly sets
  `expected_event_mechanism`; retain mismatch warnings for explicit policy.
- Keep PHP-FPM observe-only and retain the migrated Unbound remediation module.

## 0.5.5.0

- Add a package-managed modular watchdog runner with disabled package defaults
  under `/usr/lib/argent-sentinel/watchdog.d/`, opt-in operator overrides under
  `/etc/argent-sentinel/watchdog.d/`, and bounded per-module process isolation.
- Add independent multi-address administrative and emergency notification
  categories, transition deduplication, concise individual emergency delivery,
  and daily administrative summaries.
- Migrate the existing five-minute Unbound watchdog into the framework while
  preserving pre-restart evidence collection, bounded restart, recovery
  verification, retention, and administrative reporting.
- Accept harmless horizontal whitespace in the recognized legacy Unbound
  systemd/configuration directives so migration matches the actual production
  units without weakening the known-implementation guard.
- Add an observe-only PHP-FPM 8.5 watchdog for master/service health, zombies,
  FastCGI queues, event mechanism, incremental rapid-exit/epoll log analysis,
  and local application probes.
- Treat each positive PHP-FPM master PID as a separate log-analysis epoch:
  rebase the incremental log cursor when the master changes while continuing
  current-state checks, so a former master shutdown is not attributed to its
  replacement.
- Require two consecutive unhealthy PHP-FPM samples before notification and do
  not enable automatic PHP recovery in this release.
- Add root-only current state and transition history plus a sanitized watchdog
  snapshot and read-only Watchdogs dashboard page with stale-state detection.
- Present the Debconf local-protection recommendation as the prominent note
  heading and render discovery details as real paragraphs instead of literal
  escaped newline sequences.
- Fix the time-sensitive network-candidate unit fixture so the complete test
  suite remains deterministic after its original July 2026 evidence window.
- Defer Prometheus/Grafana export and PHP automatic remediation until the native
  watchdog framework has production history.

## 0.5.4.0

- Add dynamic public-IPv6 local-address protection inventories for enrolled
  agents, with `host`, `lan-prefix`, `manual`, and `off` modes.
- Discover qualifying addresses on selected or IPv6-default-route interfaces,
  excluding loopback, link-local, multicast, unspecified, tentative,
  DAD-failed, deprecated, container, and tunnel interfaces by default.
- Recommend conservative `/128` host protection for virtualized, cloud, VPS,
  or uncertain systems; recommend LAN-prefix protection only for physical
  router-advertised/dynamic environments and require explicit ownership
  confirmation before broadening protection.
- Add Debian Debconf selection on first install or upgrade when no prior local
  protection choice exists, plus `dpkg-reconfigure argent-sentinel-agent`.
  Noninteractive installs use unconfirmed dynamic host mode and never silently
  protect an entire interface prefix.
- Send changed inventories immediately and periodic heartbeats through the
  existing mTLS/idempotent agent transport, prioritizing protection updates
  ahead of ordinary telemetry backlogs.
- Add schema version 9 current and immutable history tables for per-node
  inventories, bounded freshness/grace handling, and an atomically published
  effective-protection state file.
- Merge fresh and grace-period node inventories with static protected CIDRs in
  dashboard review, while the root-owned processor independently loads the
  current state and fails closed when that state is missing, invalid, or stale.
- Bound remote dynamic inventory prefixes to no broader than `/24` IPv4 or
  `/48` IPv6; unsafe connected prefixes fall back to host protection.
- Add dashboard visibility for node mode, confirmation source, freshness,
  discovered addresses, effective CIDRs, and publication health.
- Keep automatic CIDR blocking disabled.

## 0.5.3.1

- Add a dedicated `enforcement_protection.protected_cidrs` policy that blocks
  CrowdSec enforcement without exempting the protected network from telemetry.
- Continue treating `trusted_cidrs` as enforcement-protected for backward
  compatibility.
- Mark CIDR proposals that overlap configured protections in dashboard snapshots,
  suppress 180- and 365-day block actions, and show the matching protected CIDR.
- Add an audited `Acknowledge protected network` action that closes the current
  proposal revision without creating a CrowdSec decision.
- Preserve an independent root-processor refusal for both trusted and dedicated
  protected CIDRs.
- Keep schema version 8 and automatic CIDR blocking disabled.

## 0.5.3.0

- Add schema version 8 for deterministic bounded CIDR proposals and immutable
  network review-action history.
- Preserve the registered allocation as the ownership scope while selecting the
  strongest bounded `/24` IPv4 or `/48` IPv6 evidence group and narrowing it to
  the most-specific common prefix.
- Record proposal revision, hostile-address count, incident/event count, active
  days, address-space coverage, derivation basis, review state, and CrowdSec
  range-decision state.
- Add audited 180-day and 365-day range blocks, keep-observing, reject, note,
  and range-removal actions through the existing write-only dashboard spool and
  root-owned review processor.
- Refuse stale proposals, prefixes broader than policy, targets outside the
  registered case, trusted-prefix overlap, unsupported durations, and block
  requests without operator justification.
- Keep failed or dry-run range enforcement open and record command outcomes in
  `network_review_actions`.
- Add network-review counts, proposal evidence, action controls, and recent CIDR
  audit history to the dashboard and daily review digest.
- Keep automatic CIDR and VPN-endpoint blocking disabled pending audited manual
  production history.

## 0.5.2.1

- Automatically close no-contact review items only after local CrowdSec IP
  enforcement is verified as applied or already existing.
- Keep failed, refused, stale, and dry-run no-contact enforcement visible for
  operator review and retry.
- Add explicit approve, keep-suppressed, duplicate/subsumed, contact-refresh,
  and note actions for suppressed WordPress credential-spray incidents.
- Return refreshed abuse contacts to the review queue without sending mail.
- Separate credential-spray and unresolved no-contact counts on the dashboard.

## 0.5.2.0

- Replace the report-attempt review count with a deduplicated incident queue.
- Add audited acknowledge, retry, suppression, permanent-no-contact, and note
  actions through a write-only spool and root-owned processor.
- Render dashboard timestamps in the server-local timezone while preserving UTC
  in machine-readable values and HTML metadata.
- Treat overlapping scheduled collector cycles as successful skipped runs.
- Remove generated Python bytecode and Debian build output from source control.

## 0.5.1.1

### Debian revision 0.5.1.1-2

- Quiesce the minute collector before package-time configuration and database
  migration, preventing shared-lock collisions at minute boundaries.
- Migrate the new bounded-grouping and report-state keys into preserved live
  collector configurations without replacing operator policy.
- Add missing dashboard-snapshot top-level reporting paths to preserved
  configurations.


- Bound provider-report groups independently from broad registered allocations.
- Preserve registered ownership scope while adding explicit batch CIDR context.
- Publish hourly run state, queued groups, outbound messages, and ban-only
  suppressions on the read-only Reports dashboard.
- Record the completed 2026-07-29 production reporting cutover and retire stale
  OpenSSH XARF follow-up items.

## 0.5.1.0

- Separate immediate enforcement from hourly CIDR provider reporting.
- Add Meta/Facebook ban-only report suppression.
- Add SSH and WordPress XARF login-attack attachments.
- Add WordPress collector inventory and reusable agent profile documentation.

## 0.5.0.5

- Treat unrestricted per-site PHP-FPM pools as a security-hardening failure.
- Stop unattended onboarding unless the operator explicitly accepts no open_basedir.
- Add clear interactive warnings and regression coverage.

## 0.5.0.4

- Restart matching PHP-FPM services automatically after successful WordPress onboarding.
- Add an explicit `--no-restart-php-fpm` maintenance-window opt-out.
- Deduplicate and verify restarts across matching pools.

## 0.5.0.3

- Add PHP-FPM open_basedir inspection and optional safe append to WordPress onboarding.
- Correct WordPress site-parent permissions and verify WP-CLI setup discovery.

# Changelog
## 0.5.0.1 — 2026-07-25
- Deliver the dashboard configuration through a systemd read-only credential,
  fixing startup when `/etc/argent-sentinel` is root-only.
- Establish `argent_site_access` as the complete per-site Nginx format while
  retaining filtered `argent_sentinel_json` as the security correlation feed.
- Normalize legacy combined and current extended records into per-site AWStats
  streams instead of passing all mixed-format logs to every site.
- Consolidate `www` aliases, skip ambiguous shared hostless records, and make
  sites without matching logs non-fatal.
- Add proposed-inventory, inspection, and per-site stream commands.
- Document the dashboard, two-log architecture, AWStats migration, and all new
  commands in README.md.

## 0.5.0 — 2026-07-25
- Add a read-only operator dashboard designed for
  `sentinel.argentwolf.org`.
- Generate bounded dashboard snapshots from the collector database under the
  existing shared lock; the unprivileged web process never opens SQLite.
- Add LAN plus HTTP Basic authentication Nginx configuration while preserving
  mTLS enforcement for `/v1/ingest`.
- Add per-site static AWStats discovery, configuration, update, and report
  generation using `%virtualname` filtering for shared extended Nginx logs.
- Add cross-log repeated-source, crawler, incident, report, Fail2ban, and
  network-case views.
- Add an operator crawler policy that permits `FacebookExternalHit` and blocks
  `Meta-ExternalAgent` with HTTP 403 responses.
- Exclude configured policy-denied User-Agents from generic high-volume
  scanner materialization while retaining hostile-path detection.
- Correct 429 review classification so sustained-path enumeration requires one
  source address; distributed crawler groups no longer receive both labels.
## 0.4.10.1 — 2026-07-25
- Permit the hardened daily-review service to write only within the collector
  state directory so SQLite can manage WAL shared-memory state.
- Retain URI `mode=ro`, `PRAGMA query_only=ON`, and the shared collector lock
  inside the review process.
- Add a SQLite busy timeout for the review connection.
- Correct operator validation documentation to use the actual
  `network_observations.occurred_at` and `occurred_epoch` columns.

## 0.4.10 — 2026-07-25
- Open the daily review database under the collector lock using SQLite
  query-only read-only mode under the collector lock so the hardened systemd unit can read the WAL-mode
  database without write access to the collector directory.
- Add a minute-level Nginx access-log tailer that exports HTTP 429 responses as
  review-only abuse-context observations.
- Canonicalize crawler identities and group distributed IPv6 pressure by `/48`
  while retaining sustained single-source path enumeration as a separate
  review signal.
- Prefer RDAP `registered_cidr` for network-case grouping and fall back to
  locally derived IPv4 `/24` and IPv6 `/64` candidate prefixes.
- Add review-only 180- and 365-day CIDR block recommendations based on distinct
  hostile addresses, incidents, and active days.
- Include CIDR cases and suggested expiration periods in the 07:00 operator
  digest; automatic CIDR enforcement remains disabled.

## 0.4.9 — 2026-07-25

- Treat externally sourced OpenSSH failures as immediately reportable after
  trusted-address checks.
- Treat Nginx requests deliberately returned as HTTP 444 as immediate hostile
  web incidents while keeping HTTP 429 traffic review-only.
- Expand the WordPress correlation window to 15 minutes without lowering its
  five-failure threshold.
- Record local Fail2ban ban notices as immutable audit events.
- Add a daily 07:00 local operator review digest for HTTP 429 pressure,
  Fail2ban bans, incidents, and report failures.
- Group distributed IPv6 crawler pressure at `/48` by default.
- Add `ARCHITECTURE.md`, `TODO.md`, and Fail2ban/review policy documentation.
- Record the missing WordPress WP-CLI `setup` subcommand as the next plugin
  blocker; the dashboard remains deferred.
- Preserve the complete SSH and Nginx evidence segment after an immediate
  one-event trigger instead of truncating the incident to its first row.
- Preserve existing nested operator configuration during package migration;
  only explicitly introduced release keys are added to existing sections.
- Record `85.203.47.0/24` and `193.37.32.0/24` as operator-review CIDR
  investigation examples rather than automatic deny rules.

## 0.4.8 — 2026-07-24

- Fix OpenSSH account-token normalization for canonical v0.4.7
  `account_key` event payloads.
- Continue accepting legacy v0.4.6 `account_hash` payloads.
- Add regression coverage through `normalize_batch()` so tests exercise the
  complete payload-normalization path rather than calling the database layer
  directly.
- Verify normalized SSH batches retain distinct pseudonymous accounts and can
  satisfy the credential-spray correlation rule.

## 0.4.7 — 2026-07-24

- Emit canonical `account_key` values for new OpenSSH event batches.
- Accept legacy v0.4.6 `account_hash` values while importing parked batches.
- Append required remote event and abuse-context globs to preserved configs
  without replacing operator reporting, policy, or node settings.
- Run the backed-up, idempotent config migration from server `postinst`.
- Rename collector counters from WordPress files to event batch files.
- Expand new-system, configuration, and WordPress onboarding documentation.
- Document the current WordPress admin-diagnostics limitation; plugin UI fixes
  are deferred until the collector path is stable.

## 0.4.6 — 2026-07-24

- Package the dedicated Nginx abuse-context logrotate service and hourly timer.
- Install a default logrotate rule when one is not already configured.
- Preserve an existing operator-managed logrotate rule during upgrades.
- Archive recognized temporary local Nginx logrotate units so package-owned
  units become authoritative.
- Enable and start the Nginx logrotate timer from the server package postinst.
- Use logrotate's standard shared state so hourly and system-wide runs cannot
  independently rotate the same active file.
- Stop and disable the timer during package removal.
- Add packaging regression tests that materialize the server package root and
  verify the new units and default rule are installed.

## 0.4.5 — 2026-07-24

- Preserve complete Nginx incident evidence after a sliding window first
  reaches the hostile-probing threshold.
- Split web-probe candidates into contiguous segments, so a later unrelated
  probe group is not pulled into an earlier incident.
- Retain redirected test-mode delivery safeguards: only the configured
  recipient override receives test reports.

## 0.4.4 — 2026-07-24

- Move the redirected test-mode notice to the very top of individual abuse
  reports and close it with a matching marker, leaving the production message
  body visually intact beneath the test-only wrapper.

## 0.4.3 — 2026-07-24
- Reformat individual Nginx abuse reports to match the established operator-facing report structure.
- Include source ports, public destination IPs, internally observed destination IPs, destination ports, Host headers, protocols, statuses, categories, targets, and user agents.
- Resolve or configure public target addresses without misreporting private reverse-proxy/NAT destinations.
- Attach a XARF v4.2.0 `connection/vulnerability_scan` `xarf.json` containing standard destination fields, hashed evidence, and every correlated connection tuple.
- Preserve test-mode recipient isolation and annotate the production suppression disposition.
- Permit `AF_NETLINK` in the packaged collector unit so Postfix sendmail can enumerate local interfaces.
- Add regression tests for MIME formatting, XARF content, target-address selection, and systemd packaging.


## 0.4.2 — 2026-07-24

- Make the configured test-mode recipient override authoritative for incident reports.
- Send test reports only to the override address; administrative Bcc delivery is disabled in test mode.
- Continue redirected test delivery when RDAP/RIPE enrichment is unavailable.
- Bypass trusted, non-global, and CrowdSec-allowlisted source suppression only in test mode.
- Label test mail prominently and record the production suppression or protection-check result in the message and audit detail.
- Preserve production source-protection behavior and all age, cutoff, duplicate, cooldown, daily-limit, and per-run guardrails.

## 0.4.1 — 2026-07-24

- Recognize OpenSSH `Invalid user ... from ... port ...` preauthentication probes as privacy-preserving SSH failure events.
- Avoid double-counting paired invalid-user close and failed-authentication records.
- Give the central API a dedicated runtime socket while retaining compatibility with the v0.4.0 socket path.
- Keep all shared runtime directories traversable by Nginx and preserved across one-shot service exits.
- Add regression coverage for IPv6 invalid-user probes, duplicate suppression, runtime paths, and version consistency.

## 0.4.0 — 2026-07-24

- Added mTLS remote node delivery through `sentinel.argentwolf.org`.
- Added an idempotent Unix-socket central ingestion API with node/site authorization.
- Added privacy-preserving OpenSSH failure collection and report policies.
- Ported high-confidence Nginx exploit-probe and bounded scanner classification from the legacy reporter.
- Added legacy sent-marker import and guarded test/production cutover tooling.
- Added source/destination tuple evidence for WordPress, Nginx, and SSH reports.
- Added operator-gated CIDR escalation mail with duplicate suppression.
- Extended Debian packages with agent/API services, PKI helpers, and remote configuration.

## 0.3.1 — 2026-07-24

- Add reproducible Debian binary-package builds for `common`, `agent`, `server`,
  and combined installations.
- Add package-owned systemd units under `/usr/lib/systemd/system`.
- Preserve existing live configuration and create a consistent SQLite backup
  before package-driven schema migration.
- Add a dedicated idempotent `migrate` command and schema-version metadata.
- Safely archive legacy systemd overrides only when they point at the previous
  `/usr/local/libexec` installation.
- Keep the v0.3.1 agent package limited to local spooling and onboarding; remote
  HTTPS delivery remains the v0.4 boundary.

## 0.3.0 — 2026-07-24

- Add normalized Nginx abuse-context JSON/JSONL ingestion.
- Add network observation, correlation, and network-case SQLite tables.
- Correlate WordPress events with network tuples by trusted request ID, with a
  bounded timestamp/path fallback.
- Include source/destination ports and protocols in abuse reports when evidence
  is available.
- Include recent qualifying CIDR context in individual incident reports.
- Add manual `network-list` and `network-set` commands without automatic CIDR
  enforcement.
- Add stable node/FQDN/central-service configuration for the future remote agent.
- Add WordPress and Nginx onboarding/staging helpers.
- Improve cutoff suppression details to include the incident `last_seen` value.

## 0.2.2 — 2026-07-23

- Add abuse-report activation cutoff, age gate, per-run limit, recipient
  cooldown, recipient daily limit, retry backoff, audit history, and test-mode
  constraints.
- Preserve cross-filesystem safe batch claiming and enrichment/status fixes.
