# Argent Sentinel Agent and Operator Notes

This file is the cross-session handoff for coding agents and operators. Keep it
current when host roles, paths, packaging, or deployment conventions change.
Do not place passwords, private keys, certificate contents, API tokens, or
other secrets here.

## Repository and branch

- Public repository: `https://github.com/thystra/argent-sentinel-collector`
- Normal branch: `main`
- Before applying a patch, run `git status --short` and preserve any local work.
- Patch paths in ChatGPT such as `/mnt/data/file.patch` exist only in the
  ChatGPT sandbox. Download the artifact before using it on a real host.

## `fafnir`: desktop/development workstation

- Normal user: `alan`
- Normal checkout: `~/src/argent-sentinel-collector`
- Browser downloads: `~/Downloads/` **with the plural `Downloads`**
- Normal Debian output: `~/src/argent-sentinel-collector/dist/deb`
- Build and test changes here before production deployment.

Typical workflow on `fafnir`:

```bash
cd ~/src/argent-sentinel-collector
git status --short
python3 ~/Downloads/apply-argent-sentinel-dashboard-awstats-stabilization-v3.py
git diff --check
python3 tests/test_v0501.py
python3 packaging/build_debs.py --revision NEXT --output-dir dist/deb
```

Use a Debian revision greater than the currently installed revision. Do not
assume `-2` is always next; confirm the installed version on the server.

## `nidhoggur`: production/server host

- Operating system: Ubuntu 24.04
- Primary role: central Argent Sentinel collector/API/dashboard, Nginx, AWStats,
  WordPress, and related services
- Administrative work is normally performed with `sudo` or a root shell.

Important live paths:

```text
/etc/argent-sentinel/                       persistent configuration and PKI
/usr/lib/argent-sentinel/                   installed Python implementation
/usr/sbin/argent-sentinel-*                 installed command wrappers
/var/lib/argent-sentinel/                   private state and publication root
/var/lib/argent-sentinel/dashboard/         sanitized dashboard snapshot
/var/lib/argent-sentinel/dashboard/awstats/ static AWStats reports
/var/lib/argent-sentinel/watchdogs/        private watchdog state and incidents
/etc/argent-sentinel/watchdog.d/           operator watchdog overrides
/run/argent-sentinel-api/                   API Unix socket runtime directory
/run/argent-sentinel-dashboard/             dashboard Unix socket runtime directory
/etc/awstats/                               generated AWStats site configuration
/var/lib/awstats/                           AWStats data/history
/etc/nginx/sites-available/                 Nginx source virtual hosts
/etc/nginx/sites-enabled/                   active Nginx virtual hosts
/var/log/nginx/                             Nginx logs
```

The active Sentinel host is normally:

```text
/etc/nginx/sites-enabled/sentinel.argentwolf.org.conf
```

The live file is operator-managed. Package updates install examples under
`/usr/share/argent-sentinel/`; they must not silently replace the live virtual
host.

## Current dashboard security boundary

- Server-level `ssl_verify_client` is `optional` so ordinary browsers can reach
  the dashboard.
- Exact `/v1/ingest` access still requires `$ssl_client_verify = SUCCESS`.
- Dashboard and AWStats locations use `satisfy all`: permitted network **and**
  HTTP Basic Authentication are both required.
- LAN allowlists must include the actual globally routed IPv6 prefix when
  clients use global IPv6; `fc00::/7` covers only ULA addresses.
- `/healthz` checks the ingestion API. `/dashboard-healthz` checks the dashboard.
- `/var/lib/argent-sentinel` remains private (`root:sentinel 0750`). The
  presentation group receives only execute/traverse ACL access on that ancestor.
- Sanitized files beneath `/var/lib/argent-sentinel/dashboard` are published as
  `root:www-data`, directories `0750`, files `0640`.
- Do not add Nginx broadly to the `sentinel` group.

## Deployment and verification

Transfer built `.deb` files from `fafnir` to an explicitly chosen staging
location on `nidhoggur`; do not assume a ChatGPT sandbox path exists there.
After installation or upgrade:

```bash
sudo nginx -t
sudo systemctl reload nginx
sudo systemctl start argent-sentinel-dashboard-snapshot.service
sudo systemctl restart argent-sentinel-dashboard.service
sudo systemctl start argent-sentinel-awstats.service
```

Verify services and paths:

```bash
sudo namei -l /var/lib/argent-sentinel/dashboard/snapshot.json
sudo getfacl -p /var/lib/argent-sentinel
sudo -u www-data test -r \
  /var/lib/argent-sentinel/dashboard/snapshot.json
curl --unix-socket /run/argent-sentinel-dashboard/dashboard.sock \
  http://localhost/healthz
sudo journalctl -u argent-sentinel-dashboard.service -n 50 --no-pager -l
sudo journalctl -u argent-sentinel-awstats.service -n 100 --no-pager -l
```

## Documentation continuity

After implementation or deployment decisions, review and update:

- `README.md` for operator-facing commands and expected results
- `ARCHITECTURE.md` for trust boundaries and data flow
- `TODO.md` for dated current state, completed tasks, unresolved defects, and
  exact next steps
- this file for stable host/path/environment conventions

## Cross-project profile

- Read `AGENTS-PROFILE.md` alongside this project handoff.
- `AGENTS-PROFILE.md` contains reusable communication, command, generated-file,
  release, and general host-layout preferences.
- Keep project-specific versions, live paths, security policy, and deployment
  state in this `AGENTS.md`.
- New generated files should include their full source path near the top and a
  commented EOF marker when the format supports comments.

## Current reporting checkpoint
- Version 0.5.8.5 (branch `fix/abuse-report-envelope-sender`) makes the three
  abuse-report sendmail calls pass `-f <abuse_reporting.from>` when `from` is a
  single valid address, so bounces go there instead of root (rewritten to
  postmaster by Postfix). Invalid `from` keeps the old argv and logs a warning.
  Not merged, tagged or deployed. Rollback: reinstall `0.5.8.4-1`.
- Version 0.5.8.4 (branch `feat/dovecot-watchdog`) adds the Dovecot IMAP
  watchdog (packaged disabled, remediate mode: reload then restart after 3
  failures, 1 per 30 min / 3 per 6 h, SMS on every remediation), the shared
  maintenance-marker helper, `argent-sentinel-maint`, and the server-package
  apt hook that sets a 30-minute Dovecot marker for `dovecot-*` changes. Not
  deployed: needs Alan's review, a merge, a `v0.5.8.4` tag and a separate
  deploy OK; enable on nidhoggur with `/etc/argent-sentinel/watchdog.d/22-dovecot.json`.
  Rollback: reinstall `0.5.8.3-1`.
- Version 0.5.8.3 (tag `v0.5.8.3`) makes packaged timer enablement
  configurable (`timers` in `collector.json` / `agent.json`, PR #17, issue
  #16). Before upgrading nidhoggur, set `timers.nginx-429-export` to `false`
  in `/etc/argent-sentinel/collector.json` or the 429-export timer will be
  re-enabled. Not deployed: needs Alan's review, a merge, a `v0.5.8.3` tag,
  and a separate deploy OK. Rollback: reinstall `0.5.8.2-1`.
- Version 0.5.8.2 (branch `release/0.5.8.2`) fixes the 0.5.8.1 rollout
  findings: `migrate` returns early, lock-free, when the schema is current;
  `lock_retry_attempts`/`lock_retry_backoff_seconds` retry the lock for
  `migrate`, `protection-state-refresh` and report-batch; the server
  preinst/postinst pause the collector, dashboard-snapshot and report-batch
  timers and restore them on exit; monotonic timers use `OnActiveSec` so they
  re-arm after boot (issue #13). Not deployed: needs Alan's review, a merge, a
  `v0.5.8.2` tag, and a separate deploy OK. Rollback: reinstall `0.5.8.1-1`.
- Version 0.5.8.1 (branch `release/0.5.8.1`) makes `process_lock()` wait up
  to `lock_wait_seconds` (default 45, range 0–600, `0` = fail-fast) for the
  shared collector lock, fixing intermittent ExecStartPre `migrate` failures
  when `dashboard-snapshot` holds the lock. PR #9. Not deployed: needs Alan's
  review, a merge of this release branch, a `v0.5.8.1` tag, and a separate
  deploy OK. Rollback: `lock_wait_seconds: 0`, or reinstall `0.5.8.0-1`. The
  recovered-SMS / zfs_replication work is not in this release.
- Version 0.5.8.0 (branch `feature/cross-node-ban-sync`) adds cross-node ban
  sync: every agent, nidhoggur's included, reports CrowdSec/fail2ban (all
  jails) bans (`decisions` transport kind, `nodes.d` service `decisions`);
  the collector merges node reports only into
  `/var/lib/argent-sentinel/server/ban-sync.sqlite3` (protection filter,
  30-day cap, loop prevention), and agents pull an Ed25519-signed
  `GET /v1/decisions` (key `/etc/argent-sentinel/ban-sync/signing.key`, 0600;
  agents pin the `.pub`) and converge CrowdSec with reason
  `argent-sentinel:<origin_node>:<reason>`. All switches default off and
  `apply.dry_run` defaults true. Never commit signing keys. Not deployed: needs Alan's OK; rollout in
  `docs/cross-node-ban-sync.md` (one day dry-run on nidhoggur + hermod first).
- Version 0.5.7.0 (branch `feature/mail-account-exists-postfix-tail`) adds
  ingest-time mail account-existence classification (`account_exists`,
  `failure_reason`; `doveadm user` by default, TTL cache keyed by a
  separate HMAC domain, no plaintext), tails Postfix SASL from
  `/var/log/mail.log` with a dev/inode/offset cursor (nidhoggur's Postfix uses
  `maillog_file`, so journald had 0 of 158 SASL failures), and splits mail
  policy into known-account slow-burn vs per-source-IP `mail-account-probe`
  (`probe_crowdsec_enforcement` default false). Collector schema gains
  `mail_account_campaigns` columns via `ensure_column`. Not deployed: IT
  Manager installs on nidhoggur only after Alan merges and tags. Never enable
  `auth_verbose_passwords` or change Dovecot/Postfix failure responses.
- Version 0.5.6.1 adds `mail_account_policy.crowdsec_enforcement` (default
  false): mail slow-burn stays dry-run / incident monitor even with global
  CrowdSec on. Install 0.5.6.1 before setting `mail_account_policy.enabled`
  on nidhoggur (0.5.6.0 has no mail gate and would issue real bans).
- Version 0.5.6.0 (branch `feature/mail-auth-ingest`) adds observe-only
  Dovecot/Postfix SASL ingest as service `mail`; see `docs/mail-auth-events.md`.
  Not deployed. PR2 adds the disabled-by-default account-keyed
  `mail_account_policy` (per-IP CrowdSec only; prefix/ASN review-only).
  Protected mailbox addresses must never be committed: configure tokens on
  the collector host (`argent-sentinel mail-account-token`).
- Version 0.5.5.1 is the current development target. Debian revision
  `0.5.5.1-1` is installed on nidhoggur; corrected revision `0.5.5.1-2` is
  pending build and deployment after the event-mechanism sandbox diagnosis.
- The 2026-07-29 production cutover retired the legacy Nginx sender and
  validated the first hourly provider delivery.
- Immediate per-IP enforcement remains independent of hourly provider email.
- Provider ownership uses the registered allocation; report aggregation uses a
  bounded batch CIDR, `/24` for IPv4 and `/48` for IPv6 by default.
- The Reports dashboard is fed only through the root-generated sanitized
  snapshot and shows queued groups, run state, message IDs, and ban-only
  suppressions.
- Meta/Facebook provider email is suppressed for configured ASN/CIDR matches
  while local decisions remain active.
- Persistent WordPress provider reporting remains disabled pending production
  volume review.
- `argent-sentinel-wordpress-sites` confirms all four production WordPress
  connector sites as `seen`.

## Current review-workflow checkpoint
- Version 0.5.3.0 extends the audited dashboard workflow to registered-network
  cases and most-specific bounded CIDR proposals.
- Human-facing times are rendered in the server-local timezone; persisted and
  machine-readable timestamps remain UTC.
- Dashboard review actions use `/var/spool/argent-sentinel/review/incoming` and
  are processed by a root-owned systemd path unit under the collector lock.
- Routine collector lock contention is a successful skipped cycle, not a failed
  unit.
- Generated Python bytecode and `dist/deb` packages are not tracked in Git.

## Current review-policy checkpoint
- Version 0.5.4.0 uses schema version 9 and adds authenticated dynamic
  local-address protection inventories from enrolled agents.
- Version 0.5.3.1 separates enforcement-protected CIDRs from trusted source
  CIDRs. Dashboard action suppression is advisory; the root review processor
  must independently reject every protected overlap.
- Dynamic protection modes are `host`, `lan-prefix`, `manual`, and `off`.
  Virtualized/uncertain nodes default to `/128` host mode; LAN-prefix protection
  requires explicit ownership confirmation. Noninteractive package setup is
  unconfirmed host mode and never silently broadens to a prefix.
- The collector publishes `/var/lib/argent-sentinel/collector/effective-protected-cidrs.json`;
  the root review processor must fail closed if configured dynamic state is
  missing, invalid, or stale.
- A no-contact incident is auto-closed only after CrowdSec returns `applied` or
  `existing`; enforcement failures remain open.
- Suppressed WordPress credential-spray incidents have explicit audited review
  dispositions and contact refresh returns to review without sending.
- Registered allocations remain ownership scopes. Proposed CrowdSec range
  decisions are bounded to no broader than `/24` for IPv4 and `/48` for IPv6,
  then narrowed to the smallest common prefix containing the selected hostile
  addresses.
- CIDR actions use the immutable request spool and root-owned review processor;
  the dashboard retains no direct database or CrowdSec access.
- Range decisions require an authenticated operator, a nonempty justification,
  a current proposal revision, trusted-prefix checks, and an approved 180- or
  365-day duration. Automatic CIDR and VPN-endpoint blocking remain disabled.

## Current watchdog checkpoint

- Version 0.5.5.1 is the current watchdog source target. Revision
  `0.5.5.1-1` is installed; revision `0.5.5.1-2` must preserve the hardened
  watchdog sandbox and skip optional PHP-FPM mechanism probing.
- Package watchdog definitions ship disabled. Enable and customize modules only
  through `/etc/argent-sentinel/watchdog.d/*.json`; do not edit package defaults.
- The existing Unbound timer/script is migrated only when its known production
  signatures match; custom local units are left untouched with a warning.
- Watchdog status and incident evidence are root-only. Dashboard publication must
  copy only `public_details`, sanitized history, and recipient-free delivery counts.
- PHP-FPM is observe-only. Do not enable automatic PHP restart until production
  thresholds, cooldowns, evidence capture, and failure-limit behavior are
  explicitly validated.
- PHP-FPM target selection is version-aware. Auto mode discovers the active
  `phpX.Y-fpm.service` and derives the matching binary, log, and process name;
  explicit operator overrides remain authoritative.
- Incremental PHP-FPM log analysis is scoped to both the selected target and a
  positive master-PID epoch. A target or positive PID change rebases the cursor
  to current EOF while current-state checks continue; never attribute a former
  target/master shutdown churn to its replacement.
- Event-mechanism enforcement is optional. Do not run `php-fpm -tt` when the
  expectation is absent, `auto`, or `any`; the hardened service cannot open
  configured `/var/log` targets. Warn only for an explicitly enforced mechanism.
- Administrative and emergency recipient groups support multiple addresses.
  Emergency recipients may be email-to-SMS gateways and receive concise mail.
- The duplicate Nextcloud-specific `application/wasm` Nginx MIME warning is a
  known benign exception; prior attempts to remove it broke Nextcloud.
