#!/usr/bin/env python3
# cf-ip-check  VERSION 1.3  (2026-12-04)
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Undertook4718
#
# Changelog:
#   1.3  Paths configurable via environment (CF_IP_CHECK_BASELINE, CF_IP_CHECK_JAIL_LOCAL)
#   1.2  If /etc/fail2ban/jail.local isn't readable, uses the nightly backup copy
#        next to this script; the OK message no longer claims a check it skipped
#   1.1  Reads Cloudflare's official API (api.cloudflare.com/client/v4/ips) with a
#        proper User-Agent; the plain-text pages block Python's default one (403)
#   1.0  First version
"""
cf-ip-check: daily check that Cloudflare's published IP ranges haven't changed.

Compares Cloudflare's published IP ranges (api.cloudflare.com/client/v4/ips) with a saved copy
(cloudflare-ips.txt next to this script) and also checks that every range is
in fail2ban's ignoreip. Reports the result to an Uptime Kuma push monitor:
  up    = nothing changed
  down  = Cloudflare changed its ranges, or fail2ban's ignoreip is missing some

When Cloudflare changes its ranges:
  1. update your router/firewall's Cloudflare IP allow-list and ignoreip in jail.local
  2. run:  cf-ip-check.py --accept      (saves the new list as the baseline)

Usage:
  cf-ip-check.py            # check and report to Kuma (run daily from cron)
  cf-ip-check.py --dry-run  # check and print, don't report to Kuma
  cf-ip-check.py --accept   # save Cloudflare's current list as the new baseline
  cf-ip-check.py --version
"""

VERSION = "1.3"

import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- settings ---
# Uptime Kuma push URL (anything after ? is ignored). Leave unset to disable.
HEALTHCHECK_URL = os.environ.get("CF_IP_CHECK_URL", "")
# Saved copy of Cloudflare's ranges, kept next to this script so it gets backed up
BASELINE = os.environ.get("CF_IP_CHECK_BASELINE") or \
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "cloudflare-ips.txt")
_HERE = os.path.dirname(os.path.abspath(__file__))
# First one that can be read is used; the second is the nightly backup copy
JAIL_LOCAL = [p for p in os.environ.get("CF_IP_CHECK_JAIL_LOCAL", "").split(":") if p] or \
    ["/etc/fail2ban/jail.local", os.path.join(_HERE, "jail.local")]
SOURCE = "https://api.cloudflare.com/client/v4/ips"
# -----------------------------------------------------------------------------

_report = True


def log(msg):
    print(msg, flush=True)


def kuma(status, msg):
    url = HEALTHCHECK_URL.split("?")[0].strip()
    if not (_report and url):
        return
    qs = urllib.parse.urlencode({"status": status, "msg": msg[:200], "ping": ""})
    try:
        urllib.request.urlopen(f"{url}?{qs}", timeout=10).read()
    except Exception as e:
        log(f"note: could not reach Uptime Kuma: {e}")


def fetch_current():
    """Download Cloudflare's ranges from its public API. Retries a few times before giving up."""
    req = urllib.request.Request(SOURCE, headers={"User-Agent": f"cf-ip-check/{VERSION}",
                                                  "Accept": "application/json"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                data = json.loads(r.read().decode())
            break
        except Exception as e:
            if attempt == 2:
                raise RuntimeError(f"could not download {SOURCE}: {e}")
            time.sleep(30)
    result = data.get("result") or {}
    if not data.get("success") or not result.get("ipv4_cidrs"):
        raise RuntimeError(f"unexpected answer from {SOURCE}: {str(data)[:150]}")
    nets = {str(ipaddress.ip_network(c, strict=False))
            for c in result.get("ipv4_cidrs", []) + result.get("ipv6_cidrs", [])}
    if len(nets) < 10:  # sanity check: never accept an obviously broken download
        raise RuntimeError(f"download looks wrong (only {len(nets)} ranges)")
    return nets


def load_baseline():
    try:
        with open(BASELINE) as f:
            return {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        return None


def save_baseline(nets):
    with open(BASELINE, "w") as f:
        f.write(f"# Cloudflare IP ranges, saved {time.strftime('%Y-%m-%d')} by cf-ip-check\n")
        for n in sorted(nets, key=lambda s: (":" in s, s)):
            f.write(n + "\n")


def missing_from_ignoreip(nets):
    """Ranges not covered by fail2ban's ignoreip. None if no jail.local can be read."""
    paths = [JAIL_LOCAL] if isinstance(JAIL_LOCAL, str) else JAIL_LOCAL
    text = None
    for path in paths:
        try:
            with open(path) as f:
                text = f.read()
            log(f"checking fail2ban ignoreip in {path}")
            break
        except OSError:
            continue
    if text is None:
        return None
    m = re.search(r"^ignoreip\s*=\s*(.+)$", text, re.MULTILINE)
    if not m:
        return set(nets)
    have = set()
    for tok in m.group(1).split():
        try:
            have.add(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            pass
    missing = set()
    for n in nets:
        net = ipaddress.ip_network(n)
        if not any(net.version == h.version and net.subnet_of(h) for h in have):
            missing.add(n)
    return missing


def main():
    global _report
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--accept", action="store_true")
    ap.add_argument("--version", action="version", version=f"cf-ip-check {VERSION}")
    args = ap.parse_args()
    _report = not args.dry_run
    log(f"cf-ip-check v{VERSION}")

    try:
        current = fetch_current()
    except RuntimeError as e:
        log(f"ERROR: {e}")
        kuma("down", f"ERROR: {e}")
        sys.exit(1)
    log(f"Cloudflare publishes {len(current)} ranges")

    saved = load_baseline()
    if saved is None or args.accept:
        save_baseline(current)
        log(f"saved {len(current)} ranges as the baseline in {BASELINE}")
        saved = current

    problems = []
    added, removed = current - saved, saved - current
    if added or removed:
        parts = []
        if added:
            parts.append("new: " + ", ".join(sorted(added)))
        if removed:
            parts.append("removed: " + ", ".join(sorted(removed)))
        problems.append("Cloudflare IP ranges changed (" + "; ".join(parts) + ")")

    missing = missing_from_ignoreip(current)
    if missing is None:
        log("note: no readable jail.local found, skipping the fail2ban check")
    elif missing:
        problems.append("missing from fail2ban ignoreip: " + ", ".join(sorted(missing)))

    if problems:
        for p in problems:
            log(f"WARNING: {p}")
        log("Fix: update the router's Cloudflare list and jail.local ignoreip, then run with --accept")
        kuma("down", " | ".join(problems))
        sys.exit(2)

    if missing is None:
        log("OK: Cloudflare's ranges match the saved copy (fail2ban check skipped)")
        kuma("up", f"OK, {len(current)} ranges unchanged (fail2ban not checked)")
    else:
        log("OK: Cloudflare's ranges match the saved copy and fail2ban's ignoreip")
        kuma("up", f"OK, {len(current)} ranges unchanged")


if __name__ == "__main__":
    main()
