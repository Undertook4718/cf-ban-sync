#!/usr/bin/env python3
# cf-aop-renew  VERSION 1.0  (2026-12-01)
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Undertook4718
#
# Changelog:
#   1.0  First version
"""
cf-aop-renew: keep Cloudflare zone-level Authenticated Origin Pulls (AOP) renewed.

Run monthly from root's cron. Each run:
  * asks Cloudflare for the zone's AOP client certificates
  * if the active one has more than RENEW_DAYS left: reports OK and stops
  * otherwise:
      1. creates a new key + client certificate, signed by your own CA (AOP_DIR)
      2. checks Apache will accept it (openssl verify against APACHE_CA_FILE);
         if not, it stops here - nothing is uploaded, nothing breaks
      3. uploads it to Cloudflare and waits until it is active
      4. deletes the old certificate(s) from Cloudflare
      5. keeps the new files in AOP_DIR (cert.crt / cert.key, plus dated copies)
  * also warns when the CA itself is getting close to expiry (needs a manual rotation)
  * reports up/down to an Uptime Kuma push monitor (HEALTHCHECK_URL)

Usage:
  cf-aop-renew.py              # check, renew only if needed
  cf-aop-renew.py --status     # show certificates and days left, change nothing
  cf-aop-renew.py --force      # renew now, even if not due
  cf-aop-renew.py --version
"""

VERSION = "1.0"

import argparse
import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- config ---
API = os.environ.get("CF_API_BASE", "https://api.cloudflare.com/client/v4")
TOKEN = os.environ.get("CF_API_TOKEN", "")
ZONE = os.environ.get("CF_ZONE_ID", "")
AOP_DIR = os.environ.get("AOP_DIR", "/root/cloudflare-aop")
APACHE_CA_FILE = os.environ.get("APACHE_CA_FILE", "/etc/apache2/cloudflare-aop/rootca.crt")
RENEW_DAYS = int(os.environ.get("RENEW_DAYS", "60"))
CERT_DAYS = int(os.environ.get("CERT_DAYS", "730"))
CA_WARN_DAYS = int(os.environ.get("CA_WARN_DAYS", "400"))
ACTIVE_TIMEOUT = int(os.environ.get("ACTIVE_TIMEOUT", "1200"))   # seconds to wait for "active"
POLL_EVERY = int(os.environ.get("POLL_EVERY", "15"))
HEALTHCHECK_URL = os.environ.get("HEALTHCHECK_URL", "").split("?")[0].strip()
CN_PREFIX = os.environ.get("AOP_CN", "aop-client")

_report = True


def log(msg):
    print(msg, flush=True)


def kuma(status, msg):
    if not (_report and HEALTHCHECK_URL):
        return
    qs = urllib.parse.urlencode({"status": status, "msg": msg[:200], "ping": ""})
    try:
        urllib.request.urlopen(f"{HEALTHCHECK_URL}?{qs}", timeout=10).read()
    except Exception as e:
        log(f"note: could not reach Uptime Kuma: {e}")


def fail(msg):
    log(f"ERROR: {msg}")
    kuma("down", f"ERROR: {msg}")
    sys.exit(1)


# --------------------------------------------------------------- cloudflare ---
def cf(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{API}/zones/{ZONE}{path}", data=data, method=method,
                                 headers={"Authorization": f"Bearer {TOKEN}",
                                          "Content-Type": "application/json",
                                          "User-Agent": f"cf-aop-renew/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            payload = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read())
        except Exception:
            payload = {"errors": [f"HTTP {e.code}"]}
        raise RuntimeError(f"Cloudflare {method} {path}: HTTP {e.code} {payload.get('errors')}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"cannot reach Cloudflare: {e.reason}")
    if not payload.get("success", False):
        raise RuntimeError(f"Cloudflare {method} {path}: {payload.get('errors')}")
    return payload.get("result")


def parse_time(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def days_until(t):
    return (t - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400 if t else None


def list_certs():
    return cf("GET", "/origin_tls_client_auth") or []


# ------------------------------------------------------------------ openssl ---
def openssl(*args):
    r = subprocess.run(["openssl", *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"openssl {args[0]} failed: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


def cert_end(path):
    out = openssl("x509", "-in", path, "-noout", "-enddate")      # notAfter=Dec  1 20:40:00 2031 GMT
    t = dt.datetime.strptime(out.strip().split("=", 1)[1], "%b %d %H:%M:%S %Y %Z")
    return t.replace(tzinfo=dt.timezone.utc)


def make_cert(workdir, days):
    ca_crt, ca_key = os.path.join(AOP_DIR, "rootca.crt"), os.path.join(AOP_DIR, "rootca.key")
    key, csr, crt, ext = (os.path.join(workdir, n) for n in ("cert.key", "cert.csr", "cert.crt", "cert.v3.ext"))
    cn = f"{CN_PREFIX} {dt.date.today().isoformat()}"
    with open(ext, "w") as f:
        f.write("basicConstraints=CA:FALSE\n")
    openssl("req", "-new", "-nodes", "-newkey", "rsa:4096", "-keyout", key, "-subj", f"/CN={cn}", "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial",
            "-out", crt, "-days", str(days), "-sha256", "-extfile", ext)
    os.chmod(key, 0o600)
    return crt, key, cn


# --------------------------------------------------------------------- main ---
def main():
    global _report
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--version", action="version", version=f"cf-aop-renew {VERSION}")
    args = ap.parse_args()
    _report = not args.status
    log(f"cf-aop-renew v{VERSION}")

    if not (TOKEN and ZONE):
        fail("CF_API_TOKEN and CF_ZONE_ID must be set (see /etc/cf-aop-renew.env)")
    for p in (os.path.join(AOP_DIR, "rootca.crt"), os.path.join(AOP_DIR, "rootca.key"), APACHE_CA_FILE):
        if not os.path.exists(p):
            fail(f"missing file {p}")

    # --- the CA itself
    ca_left = days_until(cert_end(os.path.join(AOP_DIR, "rootca.crt")))
    log(f"certificate authority: {ca_left:.0f} days left")

    # --- what Cloudflare has now
    try:
        certs = list_certs()
    except RuntimeError as e:
        fail(str(e))
    active = [c for c in certs if (c.get("status") or "").lower() == "active"]
    for c in certs:
        left = days_until(parse_time(c.get("expires_on")))
        log(f"  cloudflare cert {c.get('id')}  status={c.get('status')}  "
            f"expires={c.get('expires_on')}  ({'?' if left is None else f'{left:.0f}'} days left)")
    newest = max(active, key=lambda c: parse_time(c.get("expires_on")) or dt.datetime.min.replace(tzinfo=dt.timezone.utc), default=None)
    left = days_until(parse_time(newest.get("expires_on"))) if newest else None

    if args.status:
        log("status only - nothing changed")
        return

    due = args.force or newest is None or left is None or left <= RENEW_DAYS
    if not due:
        if ca_left <= CA_WARN_DAYS:
            msg = f"client cert OK ({left:.0f} days), but the CA expires in {ca_left:.0f} days - rotate the CA manually"
            log(f"WARNING: {msg}")
            kuma("down", msg)
            return
        log(f"OK: active certificate has {left:.0f} days left (renews at {RENEW_DAYS})")
        kuma("up", f"OK, AOP cert valid {left:.0f} more days")
        return

    reason = "forced" if args.force else ("no active certificate" if newest is None else f"{left:.0f} days left")
    log(f"renewing ({reason})")

    days = min(CERT_DAYS, int(ca_left) - 1)
    if days < RENEW_DAYS + 30:
        fail(f"the CA only has {ca_left:.0f} days left - rotate the CA before renewing")

    work = tempfile.mkdtemp(prefix="aop-", dir=AOP_DIR)
    try:
        crt, key, cn = make_cert(work, days)
        # Safety check: would Apache accept this certificate? If not, stop before touching Cloudflare.
        try:
            openssl("verify", "-CAfile", APACHE_CA_FILE, crt)
        except RuntimeError as e:
            fail(f"Apache would NOT accept the new certificate ({e}); nothing uploaded")
        log(f"created '{cn}', valid {days} days; Apache's CA file accepts it")

        with open(crt) as f1, open(key) as f2:
            try:
                new = cf("POST", "/origin_tls_client_auth", {"certificate": f1.read(), "private_key": f2.read()})
            except RuntimeError as e:
                fail(f"upload failed: {e}")
        new_id = new.get("id")
        log(f"uploaded as {new_id}, status={new.get('status')}; waiting for it to become active")

        deadline = time.time() + ACTIVE_TIMEOUT
        status = (new.get("status") or "").lower()
        while status != "active":
            if time.time() > deadline:
                fail(f"new certificate {new_id} still '{status}' after {ACTIVE_TIMEOUT}s; old one left in place")
            if status in ("deployment_timed_out", "deleted", "pending_deletion"):
                fail(f"new certificate {new_id} ended up '{status}'; old one left in place")
            time.sleep(POLL_EVERY)
            try:
                status = (cf("GET", f"/origin_tls_client_auth/{new_id}").get("status") or "").lower()
            except RuntimeError as e:
                log(f"note: status check failed, retrying: {e}")
        log("new certificate is active")

        # Keep the files: dated copies plus cert.crt / cert.key as "current"
        stamp = dt.date.today().strftime("%Y%m%d")
        for src, name in ((crt, "cert"), (key, "cert")):
            ext = os.path.splitext(src)[1]
            shutil.copy2(src, os.path.join(AOP_DIR, f"{name}-{stamp}{ext}"))
            shutil.copy2(src, os.path.join(AOP_DIR, f"{name}{ext}"))
        for p in ("cert.key", f"cert-{stamp}.key"):
            os.chmod(os.path.join(AOP_DIR, p), 0o600)

        # Remove the old certificate(s) - Cloudflare wants only one active
        removed = []
        for c in certs:
            if c.get("id") and c.get("id") != new_id:
                try:
                    cf("DELETE", f"/origin_tls_client_auth/{c['id']}")
                    removed.append(c["id"])
                except RuntimeError as e:
                    log(f"WARNING: could not delete old certificate {c['id']}: {e}")
        log(f"removed old certificate(s): {', '.join(removed) or 'none'}")
    finally:
        shutil.rmtree(work, ignore_errors=True)

    end = dt.date.today() + dt.timedelta(days=days)
    log(f"DONE: renewed, new certificate valid until about {end}")
    kuma("up", f"Renewed AOP cert, valid until {end}")


if __name__ == "__main__":
    main()
