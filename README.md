# cf-ban-sync

Push the IPs that **CrowdSec** and **fail2ban** ban on your server into a **Cloudflare IP list**, so a WAF rule blocks them at Cloudflare's edge before they ever reach you. Built for the **Cloudflare Free plan**: one list, one API call per change, no Workers, no paid features.

One Python file, standard library only, run every minute by a systemd timer. Two optional companion scripts keep the rest of a "server behind Cloudflare" setup healthy.

```
 visitor --> Cloudflare --(WAF rule: ip.src in $edge_bans --> block)
                 |
                 v
            your server --> logs --> CrowdSec / fail2ban --> ban decisions
                                                    |
                          cf-ban-sync (every minute)+--> Cloudflare list "edge_bans"
```

## Why

If your site sits behind Cloudflare's proxy, every request reaches your server **from a Cloudflare IP**. A firewall ban on the attacker's real IP on your server never matches anything, so for web traffic **the only place a ban works is at Cloudflare**.

The existing options didn't fit a free-plan home server:

- CrowdSec's original Cloudflare bouncer is deprecated, and its replacement needs a paid Workers plan.
- fail2ban's built-in Cloudflare action writes to one zone's IP Access Rules, one API call per ban, and doesn't combine with CrowdSec.
- Running both side by side means two writers competing for the free plan's single list and its rate limits.

cf-ban-sync is the single writer: it reads both tools, merges the bans, and replaces the list in one call when something changed.

## What's in this repo

| File | What it does |
|---|---|
| `cf-ban-sync.py` | The ban sync. Run every minute by `systemd/cf-ban-sync.timer`. |
| `cf-ban-sync.env.example` | Every setting, with explanations. Copy to `/etc/cf-ban-sync.env`. |
| `systemd/` | Service + timer units. |
| `cf-ip-check.py` (+ `.env.example`) | Optional. Daily check that Cloudflare's published IP ranges haven't changed and that fail2ban's `ignoreip` still covers them. |
| `cf-aop-renew.py` (+ `.env.example`) | Optional. Keeps a zone-level **Authenticated Origin Pulls** client certificate renewed automatically. See [docs/authenticated-origin-pulls.md](docs/authenticated-origin-pulls.md). |
| `apache/cloudflare-aop.conf.example` | Apache config for Authenticated Origin Pulls, with a LAN exception. |

Every script prints its version when it runs, accepts `--version`, and has a changelog at the top of the file.

## Features and safety behaviour

- **One list, one call:** the whole list is replaced with a single bulk request, and only when the set of bans actually changed (plus a full re-push every 24 h to repair drift).
- **Free-plan friendly:** caps at 10,000 items (keeps the longest-lived bans), and by default skips CrowdSec's community blocklist, which is far bigger than that.
- **Never unbans everyone by accident:** if CrowdSec or fail2ban can't be read, nothing is pushed that run.
- **Backs off on rate limits:** 5 → 10 → 20 → 40 → 60 minutes, honouring Cloudflare's `Retry-After`, instead of retrying every minute.
- **IPv6 aware:** single IPv6 addresses can be pushed as their `/64` (devices rotate the lower half of their address).
- **Skips** private, loopback and reserved addresses, plus anything in `WHITELIST`. Single IPs already covered by a banned range are dropped.
- **Unbans are automatic:** when a ban expires or is removed on the server, the next run leaves it out and it disappears from Cloudflare.
- **Optional Uptime Kuma push monitor:** "up" after every good run, "down" immediately on errors.

## Requirements

- Linux with systemd, Python 3.6+ (no pip packages)
- CrowdSec (any recent version) and/or fail2ban 0.11+ (`fail2ban-client banned`)
- A Cloudflare zone with the proxy (orange cloud) on for your sites
- Your server must log the **real visitor IP**, not Cloudflare's. For Apache use `mod_remoteip` with `RemoteIPHeader CF-Connecting-IP` and Cloudflare's ranges as `RemoteIPTrustedProxy`; for nginx use `real_ip_header CF-Connecting-IP` with `set_real_ip_from`. Otherwise CrowdSec and fail2ban will be banning Cloudflare.

## Setup

Get the files:

```bash
git clone https://github.com/Undertook4718/cf-ban-sync.git
cd cf-ban-sync
```

### 1. Cloudflare: the list, the rule, the token

1. **Create the list:** Manage Account → Configurations → Lists → *Create new list*, type **IP**.
   Name it something neutral like **`edge_bans`**.

   > ⚠️ **Do not put "crowdsec" in the list's name or description.** Cloudflare appears to treat such lists as a CrowdSec integration and allows them only **one bulk update per 24 hours**: the first push works, every later one fails with HTTP 429 / error 10040 ("you have been ratelimited"). Renaming the list fixes it. The free plan allows only one list, so the old one has to be deleted first.

2. **Create the block rule** on each domain: Security → WAF → Custom rules → *Create rule*. Expression `(ip.src in $edge_bans)`, action **Block**.
3. **Create an API token:** My Profile → API Tokens → *Create Token* → *Custom token*. Permission **Account → Account Filter Lists → Edit**, nothing else.

### 2. Install

```bash
sudo install -m 755 cf-ban-sync.py /usr/local/bin/cf-ban-sync.py
sudo install -m 600 -o root -g root cf-ban-sync.env.example /etc/cf-ban-sync.env
sudo cscli bouncers add cf-ban-sync        # copy the key it prints (skip if no CrowdSec)
sudo nano /etc/cf-ban-sync.env             # token, account ID, CrowdSec key, LAPI address
```

Find the list ID and put it in `CF_LIST_ID`:

```bash
sudo bash -c 'set -a; . /etc/cf-ban-sync.env; /usr/local/bin/cf-ban-sync.py --show-lists'
```

### 3. Dry run (changes nothing)

```bash
sudo bash -c 'set -a; . /etc/cf-ban-sync.env; /usr/local/bin/cf-ban-sync.py --dry-run' | head -n 25
```

Check the IPs look like real attackers, and that **your own public IP is not in the list**. If it is, unban it and add it to `WHITELIST`.

### 4. First push, then the timer

```bash
sudo bash -c 'set -a; . /etc/cf-ban-sync.env; /usr/local/bin/cf-ban-sync.py'    # "Cloudflare list updated: N items"
sudo cp systemd/cf-ban-sync.service systemd/cf-ban-sync.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cf-ban-sync.timer
journalctl -u cf-ban-sync -f
```

Most runs should log `no changes - skipping Cloudflare`. The WAF rule's event count in the dashboard should start rising.

### 5. Recommended companion settings

- **fail2ban `ignoreip`:** add all of Cloudflare's ranges (<https://www.cloudflare.com/ips/>). If fail2ban ever bans a Cloudflare IP locally, parts of your sites go down.
- **Never ban yourself:** add your home IP to fail2ban's `ignoreip` and to a CrowdSec whitelist. If your home IP is dynamic, use a DDNS hostname: fail2ban's `ignoreip` accepts hostnames, and CrowdSec can do it in a postoverflow whitelist with `evt.Overflow.Alert.Source.IP in LookupHost('your.ddns.name')`.
- **Lock the origin:** only allow Cloudflare's IPs to reach ports 80/443, otherwise anyone who learns your IP can bypass Cloudflare. For the strongest version, see [Authenticated Origin Pulls](docs/authenticated-origin-pulls.md).
- **Unban on the server, never in the dashboard:** the list mirrors the server, so an IP deleted only in Cloudflare is added back on the next run.

## Everyday commands

```bash
journalctl -u cf-ban-sync --since "10 min ago" --no-pager | grep cf-ban-sync.py   # recent runs
sudo bash -c 'set -a; . /etc/cf-ban-sync.env; /usr/local/bin/cf-ban-sync.py --dry-run'   # what would be pushed
sudo bash -c 'set -a; . /etc/cf-ban-sync.env; /usr/local/bin/cf-ban-sync.py --force'     # push now
sudo systemctl stop cf-ban-sync.timer      # pause (Cloudflare keeps the current blocks)

# unban
sudo cscli decisions delete --ip 1.2.3.4
sudo fail2ban-client unban 1.2.3.4
```

Tip: `cscli decisions list` only shows the newest 100 alerts by default. Use `--limit 0` when searching for an IP, or delete with `cscli decisions delete --ip <address>`, which removes every decision on that address.

## Logging

`cf-ban-sync.py` runs every minute, so by default (`QUIET=y`, since v1.6) a timer run that changes nothing logs **nothing**. Anything that does happen - a list update, a warning, an error - is logged in full, together with that run's ban counts. Running the script by hand in a terminal always prints everything. Set `QUIET=n` in `/etc/cf-ban-sync.env` to log every run.

```bash
journalctl -u cf-ban-sync.service --since today -o cat
```

## Monitoring with Uptime Kuma (optional)

Create a **Push** monitor and put its URL in `HEALTHCHECK_URL`, **without** the `?status=up&msg=OK&ping=` part: an unquoted `&` breaks the config file when it's loaded by bash. The script adds status and message itself.

| Script | Suggested interval | Goes "down" when |
|---|---|---|
| cf-ban-sync | 300 s, 1 retry | any error (immediately), no runs for ~10 min, rate-limited for over an hour |
| cf-ip-check | 90000 s (25 h) | Cloudflare changed its ranges, `ignoreip` is missing one, download failed |
| cf-aop-renew | 90000 s (25 h) | any error, or the CA is close to expiry |

## cf-ip-check (optional)

Run daily. It compares Cloudflare's published ranges (`api.cloudflare.com/client/v4/ips`) with a saved baseline and checks fail2ban's `ignoreip` covers them. When Cloudflare changes something, it stays "down" until you update your firewall allow-list and `ignoreip`, then run `cf-ip-check.py --accept`. Settings are in `cf-ip-check.env.example`.

## cf-aop-renew (optional)

Keeps a **zone-level Authenticated Origin Pulls** client certificate signed by your own CA renewed. Before uploading a new certificate it checks Apache would accept it, so a mistake can't take your sites down. Full guide: [docs/authenticated-origin-pulls.md](docs/authenticated-origin-pulls.md).

## Troubleshooting

| Log message | Likely cause | Fix |
|---|---|---|
| `WARNING: Cloudflare rate limit ... backing off` | Cloudflare refused a list write (429 / 10040) | Usually clears by itself. If it never clears, check the list name/description don't contain "crowdsec". |
| `CrowdSec LAPI rejected the API key (403)` | Bouncer key revoked | `cscli bouncers add cf-ban-sync`, update `CROWDSEC_API_KEY` |
| `cannot reach http://127.0.0.1:8080` | CrowdSec down or on another port | `systemctl status crowdsec`, check `listen_uri` in `/etc/crowdsec/config.yaml` |
| `fail2ban-client banned failed` | fail2ban stopped or older than 0.11 | restart / upgrade, or `INCLUDE_FAIL2BAN=0` |
| Cloudflare `HTTP 403` / `Authentication error` | Token deleted or missing permission | New token with Account Filter Lists: Edit |
| Cloudflare `HTTP 404` | Wrong account or list ID | `--show-lists` |
| Health check never reaches Kuma, no error | `&` in `HEALTHCHECK_URL` broke the bash-loaded config | Remove everything from `?` onwards |

After changing CrowdSec or fail2ban configuration, prefer `systemctl restart` over `reload`: reloads have been seen to silently not apply new whitelists or ban actions.

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
