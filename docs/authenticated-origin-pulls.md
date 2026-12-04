# Authenticated Origin Pulls with your own CA (and automatic renewal)

Allowing only Cloudflare's IP ranges to reach your server isn't enough: **every Cloudflare customer** shares those ranges. Someone who learns your origin IP can point *their own* Cloudflare zone at it and bypass your WAF rules and ban list.

**Zone-level Authenticated Origin Pulls (AOP)** fixes that. Cloudflare presents a client certificate signed by **your** CA when it connects to your server, and Apache refuses connections that don't carry it. Cloudflare's shared "global" AOP certificate is the same for every customer who enables it, so it doesn't close this gap. Use your own.

This guide sets up AOP **without downtime** and lets `cf-aop-renew.py` renew the client certificate automatically.

## The order matters

| Stage | Apache | Cloudflare | Visitors |
|---|---|---|---|
| 1 | accepts a certificate if offered, requires nothing | AOP off | unaffected |
| 2 | same | your certificate uploaded, AOP **on** | unaffected; Apache now sees `SUCCESS` |
| 3 | **requires** the certificate (LAN excepted) | on | unaffected; anything else gets 403 |

Doing stage 3 before stage 2 returns 403 to everyone until you finish.

## Prerequisites

- Cloudflare SSL/TLS mode **Full** or **Full (strict)**
- Apache with `mod_ssl`
- An API token with **Zone → SSL and Certificates → Edit** for your zone (for `cf-aop-renew.py`)
- Your **Zone ID** (domain → Overview → right sidebar)

## 1. Create your CA (20 years)

```bash
sudo bash -c '
set -e
mkdir -p /root/cloudflare-aop && chmod 700 /root/cloudflare-aop && cd /root/cloudflare-aop
openssl genrsa -out rootca.key 4096
openssl req -x509 -new -nodes -key rootca.key -sha256 -days 7300 -subj "/CN=example.com AOP root" -out rootca.crt
chmod 600 rootca.key
openssl x509 -in rootca.crt -noout -subject -enddate
'
```

`rootca.key` is the most sensitive file in this setup: whoever has it can mint certificates your server trusts. Keep it root-only, and think twice before copying it into backups.

## 2. Apache, stage 1: accept, don't require

```bash
sudo mkdir -p /etc/apache2/cloudflare-aop
sudo cp /root/cloudflare-aop/rootca.crt /etc/apache2/cloudflare-aop/rootca.crt
sudo cp apache/cloudflare-aop.conf.example /etc/apache2/conf-available/cloudflare-aop.conf
sudo nano /etc/apache2/conf-available/cloudflare-aop.conf
```

For now, **comment out the whole `<If ...> ... </If>` block** and **uncomment the `GlobalLog` line**. Then:

```bash
sudo a2enconf cloudflare-aop
sudo apache2ctl configtest && sudo systemctl reload apache2
sudo tail -n 5 /var/log/apache2/aop-verify.log      # browse a site first; expect NONE
```

## 3. Upload the client certificate with cf-aop-renew

```bash
sudo install -m 700 cf-aop-renew.py /usr/local/bin/cf-aop-renew.py
sudo install -m 600 -o root -g root cf-aop-renew.env.example /etc/cf-aop-renew.env
sudo nano /etc/cf-aop-renew.env                     # CF_API_TOKEN, CF_ZONE_ID
sudo bash -c 'set -a; . /etc/cf-aop-renew.env; /usr/local/bin/cf-aop-renew.py --force'
```

`--force` creates a client certificate signed by your CA, checks Apache's CA file accepts it, uploads it, waits until Cloudflare shows it **active**, and removes any older zone certificate.

## 4. Turn AOP on in Cloudflare (stage 2)

Dashboard → SSL/TLS → Origin Server → **Authenticated Origin Pulls** → **Zone-level: On** (leave Global off).
After a minute or two:

```bash
sudo tail -n 8 /var/log/apache2/aop-verify.log
```

Cloudflare connections should show `SUCCESS aop-client <date>`. Wait about 10 minutes and confirm **no** non-local connections still show `NONE`:

```bash
sudo awk '$3 !~ /^(192\.168\.|127\.)/ && $4 == "NONE"' /var/log/apache2/aop-verify.log | tail
```

(The timestamp contains a space, so the IP is column 3 and the result column 4.)

## 5. Enforce (stage 3)

Uncomment the `<If>` block again, adjusting the LAN ranges to your network, then:

```bash
sudo apache2ctl configtest && sudo systemctl reload apache2
```

Your sites should load as normal. Comment the `GlobalLog` line out again once you're happy.

> ⚠️ **Don't browse your sites while the zone-level toggle is off and Apache is enforcing.** Every request gets 403, and a fail2ban jail like `apache-auth` (which matches "client denied by server configuration") may ban you. Whitelist your own IP first if you want to test this.

**Emergency off:** `sudo a2disconf cloudflare-aop && sudo systemctl reload apache2`.

## 6. Automatic renewal

Run it daily from root's crontab. It only acts when 60 days or fewer are left:

```
23 7 * * * /bin/bash -c 'set -a; . /etc/cf-aop-renew.env; /usr/local/bin/cf-aop-renew.py' >> /var/log/cf-aop-renew.log 2>&1
```

Optionally add an Uptime Kuma push monitor (`HEALTHCHECK_URL`, without the `?...&...` part; interval 90000 s). Check the state any time with `cf-aop-renew.py --status`.

## Rotating the CA (once every ~20 years), without downtime

`cf-aop-renew.py` reports "down" `CA_WARN_DAYS` (default 400) before the CA expires.

1. Keep the old CA: `mkdir /root/cloudflare-aop/old-ca && cp -p /root/cloudflare-aop/rootca.* /root/cloudflare-aop/old-ca/`
2. Create the new CA as `rootca-new.key` / `rootca-new.crt` (as in step 1).
3. Make Apache trust **both**: `cat old-ca/rootca.crt rootca-new.crt > /etc/apache2/cloudflare-aop/rootca.crt`, then configtest and reload.
4. Make the new CA the signing CA: rename `rootca-new.*` to `rootca.*` and delete `rootca.srl`.
5. `cf-aop-renew.py --force`. This uploads a certificate from the new CA and deletes the old one.
6. When the verify log shows only the new certificate name, make Apache trust only the new CA (`cp /root/cloudflare-aop/rootca.crt /etc/apache2/cloudflare-aop/rootca.crt`), then reload.

Long-lived connections (video streams, for example) keep the old certificate until they close. A graceful reload doesn't cut them off.

## If the CA key is lost

Create a new CA, copy its `rootca.crt` into Apache's CA file **alongside** the old one, run `cf-aop-renew.py --force`, then remove the old CA from Apache's file. If the old CA certificate is gone too, briefly disable enforcement (`a2disconf cloudflare-aop`), set things up again, and re-enable it.
