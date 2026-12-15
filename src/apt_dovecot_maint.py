#!/usr/bin/env python3
# src/apt_dovecot_maint.py
"""APT hook: Dovecot maintenance marker around dovecot-* package changes.

Installed as /usr/lib/argent-sentinel/apt-dovecot-maint and wired up by
/etc/apt/apt.conf.d/80argent-sentinel-dovecot-maint:

* ``pre`` runs from ``DPkg::Pre-Install-Pkgs`` with VersionHelper protocol 3 on
  stdin. When a ``dovecot-*`` package is installed, upgraded, reinstalled or
  removed in the transaction it writes a 30-minute marker
  (/var/lib/argent-sentinel/watchdogs/maintenance/dovecot.json) so the
  Dovecot watchdog does not reload or restart Dovecot mid-upgrade.
* ``post`` runs from ``DPkg::Post-Invoke`` and removes the marker only when this
  hook wrote it (``created_by`` is ``apt`` or ``unattended-upgrades`` and
  ``hook`` is ``apt-dovecot-maint``). A marker set by hand stays.

It never makes apt fail: stdin is always drained, every error is logged to
the journal (logger -t argent-sentinel-maint) and the exit status is 0.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Iterable, Mapping, Sequence, TextIO

from watchdog_maintenance import (
    assess_marker,
    build_marker,
    default_marker_path,
    read_marker_data,
    write_marker,
)

HOOK_ID = "apt-dovecot-maint"
HOOK_CREATORS = {"apt", "unattended-upgrades"}
MARKER_SECONDS = 1800
PACKAGE_RE = re.compile(r"^dovecot-[a-z0-9][a-z0-9+.-]*$")
DEB_NAME_RE = re.compile(r"^([a-z0-9][a-z0-9+.-]*)_")
TAG = "argent-sentinel-maint"
MARKER_PATH = default_marker_path("dovecot")


def log(message: str, priority: str = "user.notice") -> None:
    """Journal via logger(1); never raises."""

    try:
        subprocess.run(["logger", "-t", TAG, "-p", priority, "--", message], timeout=5,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except Exception:  # noqa: BLE001 - logging must never fail the hook
        try:
            print(f"{TAG}: {message}", file=sys.stderr)
        except Exception:  # noqa: BLE001
            pass


def _action(old: str, direction: str, new: str, target: str) -> str:
    if target == "**REMOVE**":
        return "remove"
    if target == "**CONFIGURE**":
        return "configure"
    if old in {"", "-"}:
        return "install"
    if direction == "=":
        return "reinstall"
    if direction == ">":
        return "downgrade"
    return "upgrade"


def parse_versionhelper(text: str) -> list[dict[str, str]]:
    """Package actions from DPkg::Pre-Install-Pkgs input.

    Version 3: "VERSION 3", configuration lines, a blank line, then one line
    per package: ``name old-ver old-arch old-ma <|>|= new-ver new-arch new-ma
    action`` where action is a .deb path, **CONFIGURE** or **REMOVE**
    ("-" for an absent version). Version 2 lines (``name old <|>|= new
    action``) and version 1 input (only .deb paths) are accepted too.
    """

    lines = text.splitlines()
    body: Iterable[str] = lines
    if lines and lines[0].startswith("VERSION "):
        try:
            body = lines[lines.index("", 1) + 1:]
        except ValueError:
            body = []
    entries: list[dict[str, str]] = []
    for line in body:
        fields = line.split()
        if not fields:
            continue
        if len(fields) >= 9:
            name, old, _, _, direction, new, _, _, target = fields[:9]
        elif len(fields) == 5:
            name, old, direction, new, target = fields
        elif len(fields) == 1 and fields[0].endswith(".deb"):
            match = DEB_NAME_RE.match(os.path.basename(fields[0]))
            if not match:
                continue
            name, old, direction, new, target = match.group(1), "?", "<", "?", fields[0]
        else:
            continue
        name = name.split(":", 1)[0]
        entries.append({"package": name, "action": _action(old, direction, new, target),
                        "old": old, "new": new})
    return entries


def dovecot_changes(entries: Iterable[Mapping[str, str]]) -> list[dict[str, str]]:
    """dovecot-* packages being installed, upgraded, reinstalled or removed."""

    return [dict(item) for item in entries
            if PACKAGE_RE.match(item["package"]) and item["action"] != "configure"]


def detect_creator(proc_root: str = "/proc", pid: int | None = None, max_depth: int = 25) -> str:
    """'unattended-upgrades' when an ancestor process is unattended-upgrade(s),
    else 'apt'. Walks the parent chain via /proc/<pid>/stat and cmdline."""

    current = os.getppid() if pid is None else pid
    for _ in range(max_depth):
        if current <= 1:
            break
        base = Path(proc_root) / str(current)
        try:
            argv = (base / "cmdline").read_bytes().split(b"\0")
            stat = (base / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            break
        names = [os.path.basename(item.decode("utf-8", "replace")) for item in argv[:3] if item]
        if any(name.startswith("unattended-upgrade") for name in names):
            return "unattended-upgrades"
        try:
            current = int(stat.rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            break
    return "apt"


def is_own_marker(data: Mapping[str, Any] | None) -> bool:
    return bool(data) and data.get("hook") == HOOK_ID and str(data.get("created_by", "")) in HOOK_CREATORS


def pre(text: str, *, marker_path: str = MARKER_PATH, now: int | None = None, creator: str | None = None) -> dict[str, Any]:
    changes = dovecot_changes(parse_versionhelper(text))
    if not changes:
        return {"action": "none"}
    now = int(time.time()) if now is None else now
    path = Path(marker_path)
    existing = read_marker_data(path)
    if existing is not None and not is_own_marker(existing):
        try:
            mode = path.stat().st_mode
        except OSError:
            mode = None
        import json  # noqa: PLC0415

        judged = assess_marker(json.dumps(existing), now, 6, mode)
        if judged.get("status") == "active":
            return {"action": "kept-operator-marker", "created_by": existing.get("created_by")}
    creator = creator or detect_creator()
    summary = ", ".join(f"{item['package']} ({item['action']})" for item in changes[:8])
    if len(changes) > 8:
        summary += f", +{len(changes) - 8} more"
    marker = build_marker(f"{creator} transaction: {summary}"[:300], creator, MARKER_SECONDS, now,
                          hook=HOOK_ID, packages=[item["package"] for item in changes])
    write_marker(path, marker)
    return {"action": "set", "created_by": creator, "packages": marker["packages"]}


def post(*, marker_path: str = MARKER_PATH) -> dict[str, Any]:
    path = Path(marker_path)
    data = read_marker_data(path)
    if data is None:
        return {"action": "none"}
    if not is_own_marker(data):
        return {"action": "kept-operator-marker", "created_by": data.get("created_by")}
    path.unlink()
    return {"action": "cleared", "created_by": data.get("created_by")}


def main(argv: Sequence[str] | None = None, stdin: TextIO | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    mode = args[0] if args else ""
    stream = sys.stdin if stdin is None else stdin
    text = ""
    try:
        # Drain stdin first so apt never sees a broken pipe, whatever happens next.
        if mode == "pre" and stream is not None:
            text = stream.read()
        marker_path = os.environ.get("ARGENT_SENTINEL_DOVECOT_MARKER", MARKER_PATH)
        if mode == "pre":
            result = pre(text, marker_path=marker_path)
        elif mode == "post":
            result = post(marker_path=marker_path)
        else:
            log(f"apt hook called with unknown mode {mode!r}; ignored", "user.warning")
            return 0
        if result["action"] == "set":
            log(f"dovecot maintenance marker set for 30 min by {result['created_by']}: {', '.join(result['packages'])}")
        elif result["action"] == "cleared":
            log(f"dovecot maintenance marker cleared after the {result['created_by']} transaction")
        elif result["action"] == "kept-operator-marker":
            log(f"dovecot maintenance marker left alone ({mode}): set by {result['created_by']}, not by this hook")
    except BaseException as exc:  # noqa: BLE001 - the hook must never fail apt
        if mode == "pre" and stream is not None and not text:
            try:
                stream.read()
            except Exception:  # noqa: BLE001
                pass
        log(f"apt hook {mode or '?'} error ignored: {exc.__class__.__name__}: {exc}", "user.err")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except BaseException:  # noqa: BLE001
        raise SystemExit(0)

# EOF src/apt_dovecot_maint.py
