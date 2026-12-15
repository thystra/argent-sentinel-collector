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
/var/lib/argent-sentinel/watchdogs/maintenance/  planned-maintenance markers (argent-sentinel-maint)
/etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint  Dovecot marker around dovecot-* apt changes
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
The marker is judged by the shared helper described in
[Planned-maintenance markers](#planned-maintenance-markers); its file and the
12 h default stay specific to this module.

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

### Dovecot IMAP (`dovecot`)

Packaged disabled (`70-dovecot.json`), `mode: "remediate"`, every 60 s on the
common one-minute timer. Enable it with a small local file; the nidhoggur
example ships as `config/host-local/nidhoggur-22-dovecot.json.example`
(installed to `/usr/share/argent-sentinel/examples/`) and goes to
`/etc/argent-sentinel/watchdog.d/22-dovecot.json`:

```json
{
  "enabled": true,
  "id": "dovecot",
  "mode": "remediate"
}
```

Checks. None uses credentials, and every command and socket has a timeout
(`command_timeout_seconds` 10, `journal_timeout_seconds` 15,
`greeting_timeout_seconds` 10):

| Check | How | On failure |
| --- | --- | --- |
| `service` | `systemctl is-active dovecot.service` | counts toward remediation |
| `imap_greeting` | implicit-TLS connect to `127.0.0.1:993`, first line must start with `* OK` within 10 s, then close | counts toward remediation |
| `auth_worker` | at least `auth_worker_min` (1) `dovecot/auth -w` processes in `ps -eo pid=,args=` | counts toward remediation |
| `auth_timeouts` | new `auth: Error: ... timed out after` lines (`auth_timeout_pattern`) in `journalctl -u dovecot.service` after the saved journal cursor | counts toward remediation |
| `imap_login_capacity` | `dovecot/imap-login` count against `process_limit` (`imap_login_process_limit`, or `doveconf -h service/imap-login/process_limit`, then `default_process_limit`, cached 1 h); warns at `imap_login_warn_ratio` (80 %) | **warning only**, emailed once per episode, never remediated |

- **TLS choice.** The probe does not verify the certificate (`tls_verify: false`).
  It connects to loopback by IP, where the public certificate's name can never
  match, and it tests that Dovecot answers, not who it is. A certificate
  problem would not be fixed by a reload or restart, so it must not trigger
  one. Set `tls_verify: true` and `tls_server_name` to the certificate's name to
  verify it against the system CA store instead.
- The probe never logs in and never runs `doveadm auth test`: a fake password
  would trip fail2ban and Sentinel's own mail rules. Each probe leaves one
  `imap-login: Disconnected: ... (no auth attempts ...)` line from
  `rip=127.0.0.1` per minute; Sentinel ignores `no auth attempts` and fail2ban
  ignores loopback by default.
- **Journal cursor.** The first run only records the journal cursor, so old
  timeout lines never count. Later runs read only lines after the cursor
  (`--after-cursor`); if the cursor is rejected (journal rotated or vacuumed)
  the check reads from the time of the previous run. If `journalctl` itself
  fails the check is reported as not judged and does not count as a failure.
- **Auth workers are on demand.** Dovecot starts `auth -w` workers when a
  passdb/userdb lookup needs one and stops idle ones (`idle_kill`). On a quiet
  host that can be zero workers; set `service auth-worker { process_min_avail = 1 }`
  in Dovecot, or `auth_worker_min: 0` to disable the check. For the same reason
  the re-check after a reload or restart looks only at the service and the
  greeting; the next regular run checks workers and the journal again.

**Evidence.** On the first failed check of an incident (an incident ends when
every remediable check passes again) it writes
`<incident_dir>/dovecot/<stamp>.tar.gz` (0600; default
`/var/lib/argent-sentinel/watchdogs/incidents/dovecot/`) with `incident.txt`
(failed checks and journal matches), `ps -eo pid,ppid,stat,etimes,wchan:32,args`,
`doveadm process status`, `doveadm who`, `ss -tanp`, `ss -s`,
`systemctl status dovecot.service`, the last `journal_lines` (300) journal lines
and `/proc/<pid>/stack` of the `dovecot/auth` master and `auth -w` workers.
Each remediation attempt adds `<stamp>-remediation-<time>.txt` next to the
archive. Retention follows `retention_days`.

**Remediation (`mode: "remediate"`).** After `failures_before_remediation` (3)
consecutive failed checks, about three minutes, it runs `doveadm reload`
(`reload_timeout_seconds` 30), waits `recovery_delay_seconds` (10) and
re-checks. If that still fails it runs `systemctl restart dovecot.service`
(`restart_timeout_seconds` 90), waits and re-checks again. Restarts are on from
the start; there is no observe-first phase (`mode: "observe"` only alerts).

**Rate limit.** At most one attempt (a reload, or reload plus restart) per
`remediation_min_interval_seconds` (30 min) and `remediation_max_per_window` (3)
per `remediation_window_seconds` (6 h), kept as attempt times in the module
state (`runtime.remediations`). Beyond that the module only alerts, as
CRITICAL, once per incident, with the time the next attempt is allowed; a
failed attempt counts as that alert. Remediation resumes by itself when the
limit allows.

**Alerts.**

- Administrators: every remediation (succeeded or failed), the pause under a
  maintenance marker, a rate-limit alert, the imap-login warning, and the
  recovery after any of those. Failures that clear before the third check
  send nothing (`notification_failure_threshold: 3`).
- Emergency (SMS) recipients: **every remediation**, not only failed ones, plus
  the rate-limit alert, the 15-minute page under a marker, and the runner's
  `WATCHDOG RECOVERED` message once the incident clears (after a successful
  remediation that message follows on the next check).
- **Admin mail is delivered through Dovecot LMTP.** While Dovecot is down,
  administrator email queues in Postfix and arrives only after Dovecot is back.
  SMS (email-to-SMS gateways in `emergency_recipients`, relayed off-host) is
  the channel that still works during a Dovecot outage, which is why every
  remediation pages.

**Maintenance marker.** `/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json`
(`maintenance_marker_file`), at most `maintenance_marker_max_hours` (6, range
above 0 to 6). See [Planned-maintenance markers](#planned-maintenance-markers).
While a valid marker is active only the reload and restart pause. Checks,
evidence capture and alerts continue, and every alert carries
`remediation paused by maintenance marker (<reason>, <created_by>, until <time>)`.
Administrators are told once when the run that would have remediated is
skipped. If failures continue for more than `maintenance_page_after_seconds`
(15 min) under the marker the emergency recipients are paged once anyway.
When the marker expires or is cleared, normal remediation and the rate limits
resume on the next check.

The watchdog's systemd unit and sandbox are unchanged: incidents and state are
under `/var/lib/argent-sentinel/watchdogs` (writable), `doveadm reload`
signals the Dovecot master, `systemctl restart` goes over D-Bus like the
Unbound restart, and the probe, `ps`, `ss`, `journalctl`, `doveconf` and
`/proc/<pid>/stack` only read.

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

## Planned-maintenance markers

Markers are judged by one shared helper (`src/watchdog_maintenance.py`, also
used by `zfs_replication` with its own file and limits). A marker is JSON:

```json
{
  "reason": "dovecot 2.4 upgrade",
  "created_by": "alan",
  "created_at": 1797000000,
  "expires_at": 1797003600
}
```

`expires_at` is epoch seconds or an ISO time with offset; `reason` (up to 300
characters) and `created_by` (up to 100) are required. A marker is **ignored**,
with a WARNING in the journal, when it is expired, invalid (not JSON, missing
field, bad time), group- or world-writable, or longer than the module's
`maintenance_marker_max_hours` (counted from `created_at` and from now).
The status file shows the marker either way under
`details.maintenance_marker` (`status` `active` / `expired` / `invalid` /
`too_long` / `absent`, `reason`, `created_by`, `until`, and `ignored` with
`ignored_reason`), and the same without the file path in `public_details` for
the dashboard; the summary line used by the daily report says when a marker is
active or ignored.

### argent-sentinel-maint

```bash
sudo argent-sentinel-maint dovecot --for 30m --reason "dovecot config change"
sudo argent-sentinel-maint dovecot --show
sudo argent-sentinel-maint dovecot --clear
```

`--for` takes `30m`, `1h`, `1h30m`, `90s` or plain minutes; the default is 1 h and
anything over the watchdog's `maintenance_marker_max_hours` is refused.
`--by` overrides `created_by` (default `$SUDO_USER`). The command reads
`/etc/argent-sentinel/watchdog.json` to find the watchdog's marker file and
limit (default `/var/lib/argent-sentinel/watchdogs/maintenance/<id>.json`,
6 h) and writes it atomically, root-owned `0644` in a `0755` directory, never
group- or world-writable.

### Dovecot apt hook

The server package ships `/etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint`
(a conffile) and the helper `/usr/lib/argent-sentinel/apt-dovecot-maint`:

- `DPkg::Pre-Install-Pkgs` runs `apt-dovecot-maint pre` with
  `DPkg::Tools::Options::/usr/lib/argent-sentinel/apt-dovecot-maint::Version "3"`,
  so the helper reads apt's VersionHelper protocol 3 on stdin (one line per
  package: name, old version, arch, multi-arch, `<`/`>`/`=`, new version, arch,
  multi-arch, then a `.deb` path, `**CONFIGURE**` or `**REMOVE**`). Only when a
  `dovecot-*` package is installed, upgraded, reinstalled, downgraded or
  removed does it write a 30-minute Dovecot marker. An active marker set by
  someone else is left alone.
- `created_by` is `unattended-upgrades` when an ancestor process (walked through
  `/proc/<pid>/stat` and `/proc/<pid>/cmdline`) is `unattended-upgrade`, and `apt`
  otherwise. The environment is not used: unattended-upgrades sets nothing
  that apt, aptitude or a manual run could not also have.
- `DPkg::Post-Invoke` runs `apt-dovecot-maint post` after the dpkg run and
  removes the marker **only** if this hook wrote it (`created_by` `apt` or
  `unattended-upgrades` and `"hook": "apt-dovecot-maint"`). A marker set by
  hand with `argent-sentinel-maint` stays.
- It works the same for `apt upgrade`, `apt-get dist-upgrade`, `apt install`
  and unattended-upgrades, which all run dpkg through apt's `DPkg` hooks. With
  unattended-upgrades' minimal steps, each step runs its own pre and post.
- It never makes apt fail: the helper drains stdin, logs errors to the journal
  (`journalctl -t argent-sentinel-maint`) and exits 0, and the apt.conf lines end
  in `|| cat >/dev/null || true` (pre) and `[ -x ... ]` / `|| true` (post) so a
  removed or broken helper is harmless.
- **Interrupted apt:** Post-Invoke does not run, and the marker expires on its
  30-minute TTL; remediation then resumes on its own.
- **Plain `dpkg -i` runs no apt hooks.** Then the fallback is the normal
  3-failure (about 3-minute) trigger, or set the marker by hand first with
  `argent-sentinel-maint dovecot --for 30m --reason ...`.

Verification on nidhoggur after installing 0.5.8.4:

```bash
# (a) manual apt. In a second terminal:
watch -n1 'cat /var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json 2>/dev/null || echo no marker'
# then:
sudo apt-get install --reinstall dovecot-core
journalctl -t argent-sentinel-maint --since -10min   # "set for 30 min by apt: dovecot-core", then "cleared"

# (b) unattended-upgrades loads the hook configuration
apt-config dump | grep apt-dovecot-maint
sudo unattended-upgrade --dry-run -d 2>&1 | grep -iE 'dovecot|apt-dovecot-maint'
#     For an end-to-end check, let unattended-upgrades install a pending
#     dovecot-* security update (or reinstall one through it) and look for
#     "set for 30 min by unattended-upgrades" in journalctl -t argent-sentinel-maint.

# (c) interrupted apt: apt blocks Ctrl-C while dpkg runs, so simulate an
#     interrupted transaction by running only the pre half of the hook:
printf 'VERSION 3\n\ndovecot-core 1:2.3 amd64 same = 1:2.3 amd64 same /var/cache/apt/archives/dovecot-core_1%%3a2.3_amd64.deb\n' |
  sudo /usr/lib/argent-sentinel/apt-dovecot-maint pre
sudo argent-sentinel-maint dovecot --show   # active, created_by apt, until about +30 min
#     Do not run "post". After 30 min --show and the watchdog status report
#     maintenance_marker.status "expired" (ignored) and remediation is live
#     again; remove the stale file with: sudo argent-sentinel-maint dovecot --clear
```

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

sudo argent-sentinel-maint dovecot --for 30m --reason "planned change"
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
