#!/usr/bin/env python3
# cf-ban-sync  VERSION 1.6  (2026-12-05)
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Undertook4718
#
# Changelog:
#   1.6  QUIET=y (the default): when run by the timer, runs that change nothing
#        log nothing; anything that happens (update, warning, error) still logs
#        in full. Running it by hand in a terminal always shows everything.
#        Set QUIET=n to log every run like before.
#   1.5  Optional HEALTHCHECK_URL (Uptime Kuma push monitor): reports up after
#        every good run, down on errors or after an hour of rate limiting
#   1.4  Rate-limit warnings show Cloudflare's quota (q=allowed, w=window, t=reset);
#        prints its version at the start of every run; --version flag
#   1.3  Backoff grows 5 -> 10 -> 20 -> 40 -> 60 min while rate-limited
#   1.2  Waits and retries on Cloudflare rate limits instead of failing
#   1.1  No traceback when piped into `head`
#   1.0  First version
"""
cf-ban-sync: push local CrowdSec + fail2ban bans into ONE Cloudflare custom IP list.

Designed for the Cloudflare Free plan (1 custom list, 10,000 items max):
  * one writer, one list, one API call per change (bulk replace)
  * skips the API entirely when nothing changed
  * filters out CrowdSec community blocklist (CAPI) entries by default so
    you don't blow past the 10k item cap
  * never pushes private / loopback / reserved / whitelisted addresses

Pure Python 3 standard library - no pip installs needed.

Usage:
  cf-ban-sync.py              # normal sync (run from the systemd timer)
  cf-ban-sync.py --dry-run    # show what would be pushed, change nothing
  cf-ban-sync.py --force      # push even if nothing changed
  cf-ban-sync.py --show-lists # print your Cloudflare lists and their IDs
  cf-ban-sync.py --version    # print the version
"""

VERSION = "1.6"

import argparse
import ast
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- config ---

def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        die(f"missing required setting {name} (see /etc/cf-ban-sync.env)")
    return val


CF_API_BASE = env("CF_API_BASE", "https://api.cloudflare.com/client/v4")
LAPI_URL = env("CROWDSEC_LAPI_URL", "http://127.0.0.1:8080").rstrip("/")
ORIGINS = [o.strip() for o in env("CROWDSEC_ORIGINS", "crowdsec,cscli").split(",") if o.strip()]
INCLUDE_CROWDSEC = env("INCLUDE_CROWDSEC", "1") == "1"
INCLUDE_FAIL2BAN = env("INCLUDE_FAIL2BAN", "1") == "1"
FAIL2BAN_CLIENT = env("FAIL2BAN_CLIENT", "fail2ban-client")
MAX_ITEMS = int(env("MAX_ITEMS", "10000"))
IPV6_AS_64 = env("IPV6_AS_64", "0") == "1"
FORCE_RESYNC_HOURS = float(env("FORCE_RESYNC_HOURS", "24"))
STATE_FILE = env("STATE_FILE", "/var/lib/cf-ban-sync/state.json")
WHITELIST = [w.strip() for w in env("WHITELIST", "").split(",") if w.strip()]
# Uptime Kuma push URL; anything after "?" is ignored. Leave empty to disable.
HEALTHCHECK_URL = (env("HEALTHCHECK_URL", "") or "").split("?")[0].strip()
def yes_no(name, default):
    """Read a y/n setting. Accepts y/yes/true/1 and n/no/false/0 (any case)."""
    val = (env(name, default) or default).strip().lower()
    if val in ("y", "yes", "true", "1"):
        return True
    if val in ("n", "no", "false", "0"):
        return False
    print(f"note: {name}={val!r} isn't y or n - using {default}", flush=True)
    return default.lower().startswith("y")


# y = timer runs that change nothing log nothing (keeps the journal quiet).
# Has no effect when run by hand in a terminal, or with --dry-run.
QUIET = yes_no("QUIET", "y")
HTTP_TIMEOUT = 30
_health_enabled = False  # switched on in main() only for real sync runs
_quiet_active = False    # switched on in main() for quiet timer runs
_log_buffer = []


def log(msg):
    """In quiet mode, hold messages until we know the run is worth logging."""
    if _quiet_active:
        _log_buffer.append(msg)
    else:
        print(msg, flush=True)


def flush_log():
    """Something worth logging happened: print what was held, then log normally."""
    global _quiet_active
    for m in _log_buffer:
        print(m, flush=True)
    _log_buffer.clear()
    _quiet_active = False


def healthcheck(status, msg):
    """Tell Uptime Kuma how this run went. Never lets a ping failure break the sync."""
    if not (_health_enabled and HEALTHCHECK_URL):
        return
    qs = urllib.parse.urlencode({"status": status, "msg": msg[:200], "ping": ""})
    try:
        urllib.request.urlopen(f"{HEALTHCHECK_URL}?{qs}", timeout=10).read()
    except Exception as e:
        flush_log()
        print(f"note: health check ping failed: {e}", flush=True)


def die(msg, code=1):
    flush_log()
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)
    healthcheck("down", f"ERROR: {msg}")
    sys.exit(code)


# ------------------------------------------------------------------ http ---

def http(method, url, headers=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw.strip() else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            payload = json.loads(raw)
        except Exception:
            payload = raw.decode(errors="replace")
        global _last_retry_after, _last_ratelimit
        _last_retry_after = e.headers.get("Retry-After") if e.headers else None
        _last_ratelimit = "; ".join(f"{h}={e.headers.get(h)}" for h in ("ratelimit", "ratelimit-policy", "Retry-After")
                                    if e.headers and e.headers.get(h)) or None
        return e.code, payload
    except urllib.error.URLError as e:
        raise RuntimeError(f"cannot reach {url}: {e.reason}")


_last_retry_after = None
_last_ratelimit = None


class RateLimited(RuntimeError):
    def __init__(self, msg, retry_after=None):
        super().__init__(msg)
        self.retry_after = retry_after


def _error_codes(payload):
    if isinstance(payload, dict):
        return {e.get("code") for e in payload.get("errors") or [] if isinstance(e, dict)}
    return set()


def cf(method, path, body=None):
    token = env("CF_API_TOKEN", required=True)
    status, payload = http(method, f"{CF_API_BASE}{path}",
                           {"Authorization": f"Bearer {token}"}, body)
    if status == 429 or 10040 in _error_codes(payload):
        try:
            ra = int(_last_retry_after) if _last_retry_after else None
        except ValueError:
            ra = None
        detail = f" [limits: {_last_ratelimit}]" if _last_ratelimit else ""
        raise RateLimited(f"Cloudflare rate limit on {method} {path}{detail}", ra)
    if status >= 400 or not isinstance(payload, dict) or not payload.get("success", False):
        errors = payload.get("errors") if isinstance(payload, dict) else payload
        raise RuntimeError(f"Cloudflare {method} {path} -> HTTP {status}: {errors}")
    return payload


# --------------------------------------------------------------- sources ---

_DUR_RE = re.compile(r"(-?[\d.]+)(h|ms|m|s|us|µs|ns)")
_DUR_MULT = {"h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "µs": 1e-6, "ns": 1e-9}


def go_duration_seconds(s):
    """Parse a Go duration like '3h59m12.5s' -> seconds (0 if unparseable)."""
    if not s:
        return 0.0
    return sum(float(n) * _DUR_MULT[u] for n, u in _DUR_RE.findall(s))


def crowdsec_bans():
    """Return list of (value, seconds_remaining, comment) from CrowdSec LAPI."""
    key = env("CROWDSEC_API_KEY", required=True)
    qs = urllib.parse.urlencode({"type": "ban", "origins": ",".join(ORIGINS)})
    status, payload = http("GET", f"{LAPI_URL}/v1/decisions?{qs}", {"X-Api-Key": key})
    if status == 403:
        raise RuntimeError("CrowdSec LAPI rejected the API key (403) - "
                           "create one with: cscli bouncers add cf-ban-sync")
    if status >= 400:
        raise RuntimeError(f"CrowdSec LAPI -> HTTP {status}: {payload}")
    out = []
    for d in payload or []:  # LAPI returns null when there are no decisions
        if (d.get("type") or "").lower() != "ban":
            continue
        if ORIGINS and d.get("origin") not in ORIGINS:
            continue  # belt-and-braces in case the LAPI ignores ?origins=
        if (d.get("scope") or "").lower() not in ("ip", "range"):
            continue
        comment = f"crowdsec:{d.get('origin')}:{d.get('scenario') or ''}"
        out.append((d.get("value"), go_duration_seconds(d.get("duration")), comment))
    return out


def fail2ban_bans():
    """Return list of (value, seconds_remaining, comment) from fail2ban."""
    try:
        res = subprocess.run([FAIL2BAN_CLIENT, "banned"], capture_output=True,
                             text=True, timeout=30)
    except FileNotFoundError:
        raise RuntimeError(f"{FAIL2BAN_CLIENT} not found")
    if res.returncode != 0:
        raise RuntimeError(f"fail2ban-client banned failed: {res.stderr.strip() or res.stdout.strip()}")
    try:
        jails = ast.literal_eval(res.stdout.strip() or "[]")
    except (ValueError, SyntaxError):
        raise RuntimeError("could not parse `fail2ban-client banned` output "
                           "(needs fail2ban 0.11 or newer)")
    out = []
    for entry in jails:
        for jail, ips in entry.items():
            for ip in ips:
                # fail2ban doesn't expose remaining time here; treat as long-lived
                out.append((ip, float("inf"), f"fail2ban:{jail}"))
    return out


# ------------------------------------------------------------- normalise ---

def to_network(value):
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None
    if net.version == 6 and IPV6_AS_64 and net.prefixlen > 64:
        net = net.supernet(new_prefix=64)
    return net


def allowed_by_cloudflare(net):
    # Cloudflare custom IP lists: IPv4 /8-/32, IPv6 /12-/128
    return (8 <= net.prefixlen <= 32) if net.version == 4 else (12 <= net.prefixlen <= 128)


def is_unroutable(net):
    a = net.network_address
    return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast \
        or a.is_reserved or a.is_unspecified


def build_items(raw):
    whitelist = [n for n in (to_network(w) for w in WHITELIST) if n]
    best = {}  # network -> (seconds, comment)
    skipped = 0
    for value, secs, comment in raw:
        net = to_network(value)
        if net is None or not allowed_by_cloudflare(net) or is_unroutable(net):
            skipped += 1
            continue
        if any(net.version == w.version and net.overlaps(w) for w in whitelist):
            skipped += 1
            continue
        if net not in best or secs > best[net][0]:
            best[net] = (secs, comment)

    # Drop entries already covered by a bigger range in the set
    nets = sorted(best, key=lambda n: (n.version, n.prefixlen))
    kept = []
    ranges = [n for n in nets if n.num_addresses > 1]
    for n in nets:
        if any(r != n and r.version == n.version and n.subnet_of(r) for r in ranges):
            continue
        kept.append(n)

    # Longest-lived bans first, so if we hit MAX_ITEMS we drop the ones expiring soonest
    kept.sort(key=lambda n: -best[n][0])
    truncated = max(0, len(kept) - MAX_ITEMS)
    kept = kept[:MAX_ITEMS]

    items = []
    for n in kept:
        ip = str(n.network_address) if n.num_addresses == 1 else str(n)
        items.append({"ip": ip, "comment": best[n][1][:500]})
    items.sort(key=lambda i: i["ip"])
    return items, skipped, truncated


# ----------------------------------------------------------------- state ---

def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)


# ------------------------------------------------------------ cloudflare ---

def show_lists():
    acct = env("CF_ACCOUNT_ID", required=True)
    for lst in cf("GET", f"/accounts/{acct}/rules/lists").get("result", []):
        log(f"{lst['id']}  name={lst['name']}  kind={lst['kind']}  items={lst.get('num_items')}")


def replace_list(items):
    acct = env("CF_ACCOUNT_ID", required=True)
    list_id = env("CF_LIST_ID", required=True)
    res = cf("PUT", f"/accounts/{acct}/rules/lists/{list_id}/items", items)
    op_id = (res.get("result") or {}).get("operation_id")
    if not op_id:
        return
    deadline = time.time() + 180
    while time.time() < deadline:
        time.sleep(2)
        op = cf("GET", f"/accounts/{acct}/rules/lists/bulk_operations/{op_id}")["result"]
        status = op.get("status")
        if status == "completed":
            return
        if status == "failed":
            raise RuntimeError(f"Cloudflare bulk operation failed: {op.get('error')}")
    raise RuntimeError(f"Cloudflare bulk operation {op_id} still pending after 180s")


# ------------------------------------------------------------------ main ---

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--show-lists", action="store_true")
    ap.add_argument("--version", action="version", version=f"cf-ban-sync {VERSION}")
    args = ap.parse_args()

    global _health_enabled, _quiet_active
    _health_enabled = not args.dry_run and not args.show_lists
    # Quiet only for unattended runs (the systemd timer), never in a terminal
    _quiet_active = QUIET and _health_enabled and not sys.stdout.isatty()

    log(f"cf-ban-sync v{VERSION}")

    if args.show_lists:
        show_lists()
        return

    raw, failures = [], []
    if INCLUDE_CROWDSEC:
        try:
            cs = crowdsec_bans()
            raw += cs
            log(f"crowdsec: {len(cs)} ban decisions (origins: {','.join(ORIGINS) or 'all'})")
        except RuntimeError as e:
            failures.append(f"crowdsec: {e}")
    if INCLUDE_FAIL2BAN:
        try:
            fb = fail2ban_bans()
            raw += fb
            log(f"fail2ban: {len(fb)} banned IPs")
        except RuntimeError as e:
            failures.append(f"fail2ban: {e}")

    # If a source failed, DON'T push - a partial set would unban everything from that source.
    if failures:
        die("; ".join(failures) + " - not touching Cloudflare this run")

    items, skipped, truncated = build_items(raw)
    log(f"prepared {len(items)} list items ({skipped} skipped as invalid/private/whitelisted)")
    if truncated:
        flush_log()
        log(f"WARNING: {truncated} entries dropped to stay under MAX_ITEMS={MAX_ITEMS}")

    digest = hashlib.sha256("\n".join(i["ip"] for i in items).encode()).hexdigest()
    state = load_state()
    stale = time.time() - state.get("last_push", 0) > FORCE_RESYNC_HOURS * 3600

    if args.dry_run:
        for i in items:
            log(f"  {i['ip']:<43} {i['comment']}")
        log("dry run - Cloudflare not modified")
        return

    if digest == state.get("digest") and not stale and not args.force:
        log("no changes - skipping Cloudflare")
        healthcheck("up", f"OK, no changes ({len(items)} items)")
        _log_buffer.clear()  # quiet mode: a run that changed nothing logs nothing
        return

    flush_log()  # from here on something is happening - log it all

    # Back off after a Cloudflare rate limit instead of retrying every minute
    wait = state.get("retry_until", 0) - time.time()
    if wait > 0 and not args.force:
        log(f"rate-limit backoff: next Cloudflare attempt in {int(wait)}s")
        _rate_limit_health(state)
        return

    try:
        replace_list(items)
    except RateLimited as e:
        # Escalate 5 -> 10 -> 20 -> ... -> 60 min while the limit persists,
        # never sooner than Cloudflare's own Retry-After
        backoff = max(e.retry_after or 0, min(3600, max(300, state.get("backoff", 0) * 2)))
        state.update({"retry_until": time.time() + backoff, "backoff": backoff})
        save_state(state)
        log(f"WARNING: {e} - backing off for {backoff}s (bans stay as they are in Cloudflare)")
        _rate_limit_health(state)
        return
    except RuntimeError as e:
        die(str(e))
    save_state({"digest": digest, "last_push": time.time(), "count": len(items)})
    log(f"Cloudflare list updated: {len(items)} items")
    healthcheck("up", f"OK, list updated ({len(items)} items)")


def _rate_limit_health(state):
    # Short rate limits clear by themselves; only alert once it has gone on for about an hour+
    if state.get("backoff", 0) >= 3600:
        healthcheck("down", "Cloudflare has rate-limited list updates for over an hour")
    else:
        healthcheck("up", "rate-limited by Cloudflare, retrying automatically")


if __name__ == "__main__":
    # Exit quietly when output is piped into `head` etc. instead of a BrokenPipe traceback
    import signal
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    main()
