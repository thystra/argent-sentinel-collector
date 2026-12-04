<!-- Source: /home/alan/src/argent-sentinel-collector/docs/watchdogs.md -->
# Modular watchdog framework

Argent Sentinel 0.5.5.1 provides a package-managed watchdog runner for local
service-health checks, evidence capture, bounded remediation, notifications,
and dashboard publication.

## Layout

```text
/etc/argent-sentinel/watchdog.json              global runner and notification policy
/etc/argent-sentinel/watchdog.d/*.json           operator overrides and local modules
/usr/lib/argent-sentinel/watchdog.d/*.json       package-owned module definitions
/usr/lib/argent-sentinel/watchdogs/              package-owned Python module implementations
/var/lib/argent-sentinel/watchdogs/status/       current machine-readable module state
/var/lib/argent-sentinel/watchdogs/incidents/    retained pre-recovery evidence
```

Definitions are merged by `id`: package defaults load first and local files load
second. Packaged modules ship disabled so a generic installation never probes or
restarts a service merely because the implementation is present. A small local
file enables a module or overrides one threshold without copying the entire
definition.

Example:

```json
{
  "id": "php_fpm",
  "enabled": true
}
```

Each module runs in a separate bounded process group. Its `timeout_seconds`
limits the module and all commands it launches; a timed-out module is terminated
and published as an error without blocking later watchdogs indefinitely.

## Notification categories

`watchdog.json` has independent recipient lists:

```json
"notifications": {
  "admin_recipients": [
    "sysadmin1@example.org",
    "sysadmin2@example.org"
  ],
  "emergency_recipients": [
    "phone1email@example.org",
    "phone2email@example.org"
  ]
}
```

Administrative recipients receive routine reports, state transitions, and
successful automatic-recovery reports. Emergency recipients receive short,
high-signal messages for critical incidents and failed remediation. Addresses
present in both groups are deduplicated. Emergency delivery is individual so
email-to-SMS gateways do not expose or combine destinations.

## Included watchdogs

### Unbound

The Unbound module preserves the pre-existing production behavior:

- run every five minutes;
- query a configured domain through `127.0.0.1`;
- on first failure, collect diagnostics before mutation;
- optionally capture GDB backtraces when GDB is installed;
- restart `unbound.service`;
- verify DNS recovery;
- retain a compressed incident bundle;
- notify administrators for every automatic recovery;
- notify emergency recipients only when recovery fails.

The server-package upgrade recognizes the known legacy
`/usr/local/sbin/unbound-watchdog.sh` and its local systemd units. Only when the
assets match the known production implementation does it create a local enable
override, migrate `EMAIL_TO` into the administrative recipient list, disable the
old timer, and archive the old assets. Custom legacy watchdogs are left intact.

### PHP-FPM

The PHP-FPM module is intentionally observe-only. In auto mode it discovers the
active `phpX.Y-fpm.service`, then derives the matching `/usr/sbin/php-fpmX.Y`
command, `/var/log/phpX.Y-fpm.log`, and `php-fpmX.Y` process name. Operators may
pin any of those values in the local override. It checks:

- service state and master PID;
- zombie workers that are direct children of the selected master and use the
  selected versioned process name;
- maximum FastCGI socket receive queue;
- effective FPM event mechanism when explicit enforcement is configured;
- new rapid worker exits since the prior check;
- new `epoll: unable to remove fd` records;
- configured local HTTPS application probes.

The package definition is disabled and has no site-specific probes. The
production nidhoggur override supplies the Nextcloud, Friendica, and Wolf & Raven
probes and enables the module. The log cursor starts at the current end of the
FPM log, so installation does not alert on historical failures. Cursor rotation
is inode-aware.

The module treats both the selected target and each positive systemd master PID
as log-analysis epoch boundaries. When the selected service/binary/log/process
identity changes, or the current positive `MainPID` differs from the prior
state's positive `metrics.main_pid`, the module records the transition and
rebases the log cursor at the current end of the selected log. This prevents a
former version or master shutdown from being charged to its replacement.
Service state, selected-master zombies, FastCGI queues, and application
probes are still evaluated during the transition check, and lines appended
during later same-target/same-master checks are analyzed normally.
Event-mechanism verification runs only when a local override explicitly sets
`expected_event_mechanism` to a concrete value such as `epoll` or `poll`.
Omitting the key, or setting it to `auto` or `any`, accepts the platform
mechanism and skips the PHP-FPM configuration command. This preserves the
hardened watchdog filesystem sandbox, because a full `php-fpm -tt` validation
attempts to open configured main logs and pool slowlogs under `/var/log`.
When enforcement is explicit, a mismatch or an indeterminate command remains a
warning and bounded command diagnostics are retained in private state.

Example auto-discovery override:

```json
{
  "id": "php_fpm",
  "enabled": true,
  "mode": "observe"
}
```

Example explicitly pinned target:

```json
{
  "id": "php_fpm",
  "service": "php8.4-fpm.service",
  "php_fpm_command": "/usr/sbin/php-fpm8.4",
  "log_file": "/var/log/php8.4-fpm.log",
  "process_name": "php-fpm8.4",
  "expected_event_mechanism": "epoll"
}
```

PHP-FPM warnings or critical results must persist for two consecutive checks
before email is sent. No PHP restart is available in 0.5.5.1.

### ZFS replication (Syncoid)

Observe-only, packaged disabled (`40-zfs_replication.json`). It reads a
per-run ledger (`ledger_file`) written by the Syncoid cron scripts
(family-infrastructure role `zfs_syncoid_jobs`, library `syncoid-ledger.sh`;
one JSON line per event: `{"epoch", "ts", "job", "event", "run", "host",
"rc", "duration_s", "reason"}` with `event` `attempt` = start, `skip` = lock
held, `success` / `failure` = end), plus read-only `zfs list`, `zpool status`,
`zpool history` and `systemctl show` output. It never runs Syncoid, takes the
replication lock or changes ZFS. `jobs` maps each job to its `source` and `target` dataset (both required). The packaged definition ships `jobs: {}` and is valid while disabled, so `validate-config` passes with no local override. Enabling the module without a local `jobs` map is a configuration error.

- a single lock skip is recorded (summary note, `skip` counter);
- warning: `skip_warn_consecutive` (3) skips in a row, a failed last run,
  `warn_hours_without_success` (3) without success, no attempt within
  `max_hours_between_attempts`, archive lag over `lag_warn_hours`,
  read-only drift under `readonly_required`, failed or missing
  maintenance (`maintenance_units`, `scrub_pools`), pool problems
  (`pool_health`). A failed run stays visible through lock skips until a
  replication run succeeds;
- critical (emergency recipients too): `critical_hours_without_success`
  (6) without success, archive lag over `lag_critical_hours`, or any
  mounted archive dataset;
- the runner sends the recovery report when the state returns to healthy,
  and (all modules) a one-time `WATCHDOG RECOVERED` message to the emergency
  recipients that were paged, when the module is healthy again. If delivery
  fails, the next healthy check retries only the recipients still waiting.

**Lag by GUID.** Per archive dataset the lag is the age of the newest source
snapshot that also exists on the archive (same GUID, from `zfs list -t
snapshot -o name,guid,creation` on both sides), so a stalled source or a
same-named but different snapshot cannot hide a gap. `missing` source
snapshots are listed. An archive dataset with no source is not alarmed on
(`details.no_source`); a source dataset missing on the archive, or with no
common snapshot, warns.

**Excluded datasets (`exclude_datasets`).** Exact names, or a prefix when the
entry ends in `/`. Two entries ship in the packaged config (Alan, 2026-12-03):

- `NEST-ARCHIVE-ZFS/NESTBackup`, the parent dataset: kept, empty by design
  (`--skip-parent`), so it never alerts. Only this exact dataset is excluded;
  its children stay monitored.
- `NEST-ARCHIVE-ZFS/NESTBackup/nest/homefolders`: kept; it may be empty
  because it is empty on nest and not in use, so having no recent snapshots
  does not alert.

Neither dataset is retired or touched. The stray empty `NEST-ARCHIVE-ZFS/NESTBackups`
is not listed and is not touched either.

**Scrub vs resilver (`scrub_pools`).** Only a scrub counts. When the last scan
is a resilver (or none) the last scrub start is taken from `zpool history`
(`zpool scrub POOL`), shown separately under `last_scrub`, or reported as
"last scrub unknown" in the notes. Unknown is never a warning; a known scrub
older than `max_age_days` is. A scrub in progress is a note.

**Pool health (`pool_health`).** Per pool: `{"pool", "expected_offline_per_mirror",
"expected_offline" (serial substrings), "accepted_errors" ({device substring:
{"read","write","cksum"}})}`. `accepted_errors` is a known baseline, not a mute:
a counter at or below the listed value is accepted, and the module warns if the
count rises above it. Unlisted counters default to 0, so any READ or WRITE error
still reports unless it has its own baseline.

The packaged definition ships the nidhoggur archive entry (Alan, 2026-12-03):

- `NEST-ARCHIVE-ZFS` DEGRADED with exactly one expected OFFLINE member per
  3-way mirror, serials pinned to `ZRS21WJV`, `ZL2PPP73` and `ZL2BN385`. A
  different serial going offline (as happens when the off-site slice rotates)
  raises an alert until the list is updated.
- `accepted_errors` for `scsi-35000c500cbb9bca7` is CKSUM 6 only (the known
  repaired errors). CKSUM 7 or any READ/WRITE error on that disk still warns.

A second OFFLINE member in a mirror, an unlisted OFFLINE member,
FAULTED/UNAVAIL/REMOVED members, data errors, scan errors, or an unexplained
DEGRADED state still warn. Other pools must be ONLINE.

**Read-only (`readonly_required`, `readonly_pending`).** Datasets under
`readonly_required` warn when `readonly=off`. Entries not yet enforced on the
host (the HIWRITE tree, until the readonly change is applied) go in
`readonly_pending`: reported as info, never a warning. Move the entry to
`readonly_required` after the change is applied.

**Maintenance marker (`maintenance_marker_file`, default
`/var/lib/argentwolf/zfs-syncoid/maintenance.json`).** For a planned lock hold longer
than about 2 h, an operator writes a JSON file with `reason`, `created_by` and
an explicit `expires_at` (epoch seconds, or ISO time with offset), optionally
`created_at` and `jobs`. While it is active and a job's newest outcome is a
lock `skip` (and the last run that really executed did not fail), the lock-hold
alerts for that job are muted: consecutive skips, hours without success and the
archive lag of its datasets (listed under `suppressed` in the notes). Nothing
else is muted: failures, mounts, read-only drift, pool health and maintenance
checks. A marker that is expired, malformed, missing a field, group/world
writable, or whose expiry is more than `maintenance_marker_max_hours` (12,
range 2-72) away is ignored and logged (`details.maintenance_marker`, a note and
a warning in the journal), so a forgotten marker cannot silence alerts.

### IPMI fans and cooling (`ipmi_sensors`)

Observe-only, packaged disabled (`50-ipmi_sensors.json`), every 60 s. Reads the
local BMC in-band with `ipmitool` (`/dev/ipmi0`, no BMC password, nothing sent
over the network). It never writes to the BMC: no SEL clear, thresholds, fan
mode, power or chassis commands, and no remediation.

Checks, from `ipmitool sdr type Fan`, `ipmitool chassis status` and
`ipmitool sel info`:

- **page** (email plus emergency recipients): a fan reading `0 RPM` or below
  `min_rpm` (700, the BMC lower non-critical threshold), a fan whose sensor
  status is not `ok` (`ns` / `No Reading` counts: an unplugged fan lead looks
  like that), a name in `expected_sensors` that the BMC does not list, or the
  chassis `Cooling/Fan Fault` bit set;
- **email**: the SEL is full (`Overflow: true`, or `Percent Used` at or above
  `sel_full_percent`, 100). A full SEL silently drops every new event, so a fan
  failure is never logged. Reported once, not repeated; it clears when the SEL
  is cleared (a host action that needs a backup and approval);
- **email**: `ipmitool` missing, `/dev/ipmi0` not accessible, a command that
  times out or fails, or no fan sensors listed at all. Unavailability never
  breaks the runner; the alert says that fans are not being watched.

`ignore_sensors` lists fan headers that are intentionally unpopulated (they
show as `ns` / `No Reading`); everything else not `ok` alerts. Defaults are
`min_rpm` 700, `sel_full_percent` 100, `check_chassis` / `check_sel` true,
`command_timeout_seconds` 20, `timeout_seconds` 90. The runner starts a module
at most every `interval_seconds`, and the whole scheduler skips a minute when
the previous run is still going, so "every minute" is best effort.

Needs root (the packaged service runs as root) and `ipmitool`; `/dev/ipmi0`
needs the `ipmi_si` / `ipmi_devintf` modules (present on the BMC hosts, today
only `nidhoggur`).

### Disk temperature (`disk_temperature`)

Observe-only, packaged disabled (`60-disk_temperature.json`), every 600 s.
Reads SMART temperatures using an explicit device type on every probe. With
`devices: []`, discovery uses `smartctl --scan`; `exclude_devices` filters the
results. Set `device_types` for each path listed explicitly in `devices` and
for each discovered path reported as `scsi`. The latter may be either a SAS
disk (`scsi`) or a SATA disk behind an HBA (`sat`). For example, a verified
SAS path can be configured as `"device_types": {"/dev/sdc": "scsi"}`.
An untyped or ambiguous path is skipped and reported to administrators.

ATA/SAT probes ask smartctl 7.4 or later to skip SMART reads when a drive is
asleep or the power-mode check is unsupported. SCSI probes use
`-n standby`; verify standby behavior on the specific SAS drive and
controller before configuring a SCSI path. Sleeping or unavailable devices
keep any previous page open until a fresh reading can confirm recovery.
No self-test is started. The module reads SCSI/SAS `Current Drive Temperature`,
ATA attribute 194 (falling back to 190), and NVMe composite `Temperature`.

| level | default | who |
|---|---|---|
| email | `warn_celsius` 50 | administrators |
| page | `page_celsius` 55 | administrators and emergency recipients (SMS) |
| urgent | `urgent_celsius` 58, **or** within `trip_margin_celsius` (2) of the drive's own `Drive Trip Temperature` (SCSI/SAS), whichever comes first | same, summary starts `URGENT:` |

A level is held until the drive is `clear_hysteresis_celsius` (2) below its
threshold, so a drive hovering at 55 does not page and recover repeatedly.
Each drive is announced once per level and episode (key: serial number); a
second drive crossing a threshold while another is already alerting is
announced too. The email carries every drive's temperature under `details`.
The emergency recipients get one `WATCHDOG RECOVERED` message when the last
page-level condition clears, even if an email-level warning remains.

If `smartctl` is missing or no drive can be read (permissions) the module
sends one email-level alert instead of failing the runner.

Needs root (the packaged service runs as root) and `smartmontools`. Reading
SMART attributes is read-only.

### Alert dedupe for sensor modules

Both modules save `runtime.announced` (`condition key -> level`) in their state
file and return `event: "alert-update"` only when a condition is new or got
worse; the runner then sends mail even though the overall status is unchanged.
After a failed alert delivery the next run announces the active conditions again.
Failed recovery delivery is retried for the recipients still waiting.
A manual `run --force --no-notify` still records what it saw as announced, so use
`status` to look without consuming an alert.
`emergency_clear: true` in a result confirms that the page-level conditions
have cleared. Unavailable readings do not confirm recovery. Modules without
this field still use `healthy` to trigger recovery.

## Commands

```bash
sudo argent-sentinel-watchdog \
  --config /etc/argent-sentinel/watchdog.json \
  validate-config

sudo argent-sentinel-watchdog \
  --config /etc/argent-sentinel/watchdog.json \
  run --force --watchdog php_fpm --no-notify

sudo argent-sentinel-watchdog \
  --config /etc/argent-sentinel/watchdog.json \
  status --json
```

The package timer runs the scheduler every minute. Each definition supplies its
own `interval_seconds`, so the common timer does not force every module to run
at the same cadence.

## Dashboard

The root-owned snapshot builder reads only the current status files and publishes
a sanitized `watchdogs` section. The unprivileged dashboard renders a Watchdogs
page showing current and stale state, mode, last check, consecutive failures,
transition timestamps, recent state history, metrics, sanitized diagnostic
detail, and notification delivery counts. Recipient addresses and private module
diagnostics are never copied into the dashboard snapshot. The dashboard cannot
execute or reconfigure watchdogs.

## Prometheus and Grafana

Prometheus-compatible metrics are intentionally deferred until the native state,
transition, and notification behavior has production history. A later release
can export watchdog health and counters without making local detection or
recovery dependent on Prometheus, Alertmanager, Grafana, or network access.

<!-- EOF: /home/alan/src/argent-sentinel-collector/docs/watchdogs.md -->
