# Debian packages

Argent Sentinel builds four architecture-independent packages:

- `argent-sentinel-common`: collector, remote-agent and central-API engines,
  command-line interfaces, examples and documentation.
- `argent-sentinel-agent`: node transport timer, WordPress/Nginx staging helpers,
  OpenSSH journald collection, node CSR creation and agent configuration.
- `argent-sentinel-server`: central ingestion API, scheduled policy collector,
  private node CA/signing helpers and legacy-reporting cutover tooling.
- `argent-sentinel`: metapackage for a combined agent/server host such as
  Nidhoggur.

## Build

On Ubuntu 24.04 or later:

```bash
sudo apt install build-essential python3
./scripts/build-debs.sh
```

Packages and `SHA256SUMS` are written to `dist/deb/`. The build uses
`dpkg-deb` directly, normalizes ownership and timestamps, and can be made
reproducible by setting `SOURCE_DATE_EPOCH`.

## Publish a release

On `fafnir`, start in a clean checkout of the verified, signed release tag.
Use an empty output directory so every published package and the checksum
file come from the same build. Record the tag's commit SHA with the release
notes. For 0.5.8.5, build Debian revision `1`.

```bash
git verify-tag v0.5.8.5 &&
  test "$(git rev-parse HEAD)" = "$(git rev-parse 'v0.5.8.5^{commit}')" &&
  test -z "$(git status --porcelain)" &&
  release_dir=$(mktemp -d) &&
  (umask 022 && ./scripts/build-debs.sh --revision 1 --output-dir "$release_dir") &&
  (cd "$release_dir" && sha256sum --strict --check SHA256SUMS) &&
  printf 'Release packages in %s\n' "$release_dir"
```

Publish all four packages and `SHA256SUMS` from that directory together.
If the final tag points at a different commit from a candidate build, use
the tagged build and its hashes when staging or pinning the packages.

## Upgrade the combined central host

Supply all four local package files to APT in one command so exact-version
package dependencies resolve without an external repository:

```bash
sudo apt install \
  ./dist/deb/argent-sentinel-common_0.5.4.0-1_all.deb \
  ./dist/deb/argent-sentinel-agent_0.5.4.0-1_all.deb \
  ./dist/deb/argent-sentinel-server_0.5.4.0-1_all.deb \
  ./dist/deb/argent-sentinel_0.5.4.0-1_all.deb
```

Existing `/etc/argent-sentinel/collector.json` and SQLite state are preserved.
A consistent SQLite backup is placed under `/var/backups/argent-sentinel/`
during server package configuration. Package installation does not enable
provider email reporting, Nginx `abuse_context` classification, or remote node
delivery in an unconfigured agent.

The server package also installs these disabled-by-configuration components:

```text
argent-sentinel-api.service
argent-sentinel-collector.timer
```

The agent package installs:

```text
argent-sentinel-agent.timer
```

The timer may be enabled while `agent.json` has `enabled: false`; in that state
the agent exits successfully without submitting data.

## Configure timers

Configure automatic runs in the `timers` object in each package's config.
Every timer currently defaults to enabled. An omitted object or key uses
that default. Each supplied value must be a JSON boolean.

| File | Timer keys |
| --- | --- |
| `/etc/argent-sentinel/collector.json` | `collector`, `watchdog`, `dashboard-snapshot`, `report-batch`, `fail2ban-export`, `nginx-429-export`, `awstats`, `nginx-logrotate`, `review-digest` |
| `/etc/argent-sentinel/agent.json` | `agent` |

To keep the Nginx 429 exporter off, add this entry to the existing
`/etc/argent-sentinel/collector.json` on the server before upgrading:

```json
{
  "timers": {
    "nginx-429-export": false
  }
}
```

Add an explicit `false` for any timer previously disabled through systemd
that should stay off. `false` disables the timer at boot and stops its
schedule immediately. An already-running oneshot can finish. `true`
enables the timer and starts its schedule. The agent's top-level
`enabled` setting still controls whether an agent run sends data.
Local systemd masks take precedence and are reported by the timer command.
Package configuration with no running systemd manager applies boot
enablement for the next boot.

On the Sentinel host whose config you edited, run:

```bash
sudo argent-sentinel-timers status
sudo argent-sentinel-timers apply
sudo argent-sentinel-timers status
```

`status` shows the desired value and its source alongside systemd's unit-file
and active states. Use `--role server` or `--role agent` before the command
to target one package on a combined host. `--timer nginx-429-export` limits
an operation to that timer.

## Roll out 0.5.8.5 on nidhoggur and hermod

**Hard prerequisite:** before unpack or configure on `nidhoggur`, merge
`"timers": { "nginx-429-export": false }` into the existing
`/etc/argent-sentinel/collector.json`. Do not replace the file. A prior
`systemctl disable` of `argent-sentinel-nginx-429-export.timer` is not
enough; if the key is omitted, package configuration will enable and start
that timer again (issue #16). See [Configure timers](#configure-timers).

Stage the four published `.deb` files and the matching `SHA256SUMS` in a
separate directory on each host. Apply the server upgrade first and verify
the collector before upgrading the agent-only host. The infrastructure
playbook's server role manages node enrollment on `nidhoggur`. Its agent
package copy on `hermod` needs separate SHA-256 validation because
`ansible.builtin.copy` expects SHA-1 in its `checksum` field. Use the verified
local package transactions below for this release. Update the infrastructure
pin with the hashes from the published build after upgrading and checking both
hosts.

On `nidhoggur`, run from the staged release directory. Supply all four
packages together to keep the exact-version dependencies satisfied.

```bash
set -- ./argent-sentinel-common_0.5.8.5-1_all.deb \
  ./argent-sentinel-agent_0.5.8.5-1_all.deb \
  ./argent-sentinel-server_0.5.8.5-1_all.deb \
  ./argent-sentinel_0.5.8.5-1_all.deb
sha256sum --strict --check SHA256SUMS &&
  sudo apt-get --no-remove install "$@" &&
  dpkg-query -W argent-sentinel-common argent-sentinel-agent \
    argent-sentinel-server argent-sentinel &&
  systemctl is-active argent-sentinel-collector.timer &&
  systemctl is-active argent-sentinel-report-batch.timer &&
  systemctl is-enabled argent-sentinel-nginx-429-export.timer
```

Confirm the four package versions are `0.5.8.5-1`, that
`apt-config dump | grep apt-dovecot-maint` shows the Dovecot apt hook, and that
`argent-sentinel-nginx-429-export.timer` is `disabled`. Observe a scheduled
collector cycle and the next scheduled report batch. Check the collector's
configured log for a successful run, including any lock wait and acquisition.
The report batch can send provider email when reporting is configured, so
verify its scheduled run and logs instead of starting it just for the check.

The Dovecot watchdog stays disabled until
`/etc/argent-sentinel/watchdog.d/22-dovecot.json` is installed (example in
`/usr/share/argent-sentinel/examples/nidhoggur-22-dovecot.json.example`). After
enabling it, run `sudo argent-sentinel-watchdog --config /etc/argent-sentinel/watchdog.json validate-config`
and the apt-hook verification steps in `docs/watchdogs.md`.

On `hermod`, run from the staged release directory and install the two agent
packages together.

```bash
sha256sum --strict --check SHA256SUMS &&
  sudo apt-get --no-remove install \
    ./argent-sentinel-common_0.5.8.5-1_all.deb \
    ./argent-sentinel-agent_0.5.8.5-1_all.deb &&
  dpkg-query -W argent-sentinel-common argent-sentinel-agent &&
  systemctl is-active argent-sentinel-agent.timer
```

Confirm both package versions are `0.5.8.5-1` and verify a successful agent
submission on the next scheduled run. Keep the verified `0.5.8.4-1` packages
available. For a package rollback, use the same host-specific package sets at
`0.5.8.4-1` in one APT transaction per host.

The server package pauses the collector, dashboard-snapshot and report-batch
timers while it configures. Running oneshot jobs get a drain period before
migration. On failure, paused timers are restored only if they were active
before the pause and are allowed by the timer config. If dpkg aborts an
unpack, the incoming package's cleanup script also restores the API service
if the pre-install script stopped it.
If an install is interrupted, `dpkg --configure -a`
restores the timers recorded in `/run/argent-sentinel-paused-timers`.

## Agent-only hosts

Install only `common` and `agent`:

```bash
sudo apt install \
  ./dist/deb/argent-sentinel-common_0.5.4.0-1_all.deb \
  ./dist/deb/argent-sentinel-agent_0.5.4.0-1_all.deb
```

Enroll the node with a certificate signed by the dedicated Argent Sentinel CA,
then configure its stable endpoint:

```bash
sudo argent-sentinel-create-node-csr hermod
sudo argent-sentinel-configure-agent \
  --node hermod \
  --fqdn hermod.argentwolf.org \
  --destination-ip PUBLIC_DESTINATION_IP \
  --sshd --enable
```

Do not enable the agent until `node.crt` and `node.key` are present and the
corresponding node authorization exists on the central server. The default
`ca_file` is the operating system CA bundle used to validate the public HTTPS
certificate for `sentinel.argentwolf.org`; the dedicated Sentinel node CA stays
on the central server for client-certificate validation.


## Dynamic local-address protection in 0.5.4.0

The agent package uses Debconf when installed for the first time or when an
upgrade finds no `local_address_protection` object in the preserved agent
configuration. Discovery is embedded in the package `config` script because
Debconf preconfiguration runs before the new package payload is unpacked.

The prompt shows current qualifying public IPv6 addresses, virtualization, the
candidate LAN prefix, and a recommendation. KVM/VPS/cloud/uncertain nodes are
recommended for `host` mode. Physical router-advertised or dynamic environments
may be recommended for `lan-prefix`, but a second prompt requires explicit
confirmation that the operator owns or controls the entire displayed prefix.
The remaining choices are `manual` and `off`.

For an unattended install:

```bash
sudo env DEBIAN_FRONTEND=noninteractive apt-get install \
  ./argent-sentinel-common_0.5.4.0-1_all.deb \
  ./argent-sentinel-agent_0.5.4.0-1_all.deb
```

Sentinel records unconfirmed `host` mode. It never silently broadens protection
to an interface prefix. Reopen the prompt later with:

```bash
sudo dpkg-reconfigure argent-sentinel-agent
```

Ordinary upgrades preserve an existing selection and do not prompt again.

## Removal and retained data

Removing packages stops their units but preserves configuration, SQLite state,
spools, reports and PKI material. Purging removes package-created configuration
where safe, but deliberately does not delete the private Sentinel CA or node
private keys. Remove those manually only after confirming they are no longer
needed.

## 0.5.1.1-2 upgrade serialization

The server package stops the collector timer before configuration and database
migration. It allows an active oneshot collector up to 30 seconds to finish,
then stops the service if necessary. Successful package configuration restores
the packaged timer through the normal enable/restart block.

The configuration migrator adds only missing `report_batching.state_file` and
`report_batching.grouping` keys to preserved collector configurations. Existing
operator values remain authoritative. The preserved dashboard-snapshot
configuration receives only wholly absent top-level reporting paths.
