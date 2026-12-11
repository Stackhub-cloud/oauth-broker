# StackHub OAuth Broker

Hosts the Google Web OAuth callback and token refresh for self-hosted Inbox.
Inbox keeps its session and calls the Gmail API directly. The broker keeps no
mail or persistent token database. It seals each Google refresh token into an
opaque handle bound to the Inbox installation that redeemed it.
The Block Stack pins the public `microstacks/oauth-broker:0.1.1` image by
digest. The image supports Linux AMD64 and ARM64.

```text
HTTPS :443 / auth.stackhub.cloud
  Caddy TLS edge
    127.0.0.1:18080 / Microstacks Vector Map
      Caddy router
        OAuth Broker root (8080/tcp)
```

## Prepare the broker Droplet

1. Use an Ubuntu host with Microstacks alpha.3 or later, Docker Swarm and Docker
   Compose. Point the `auth.stackhub.cloud` A record at this host. Only publish
   an AAAA record if IPv6 reaches the same host. Allow inbound TCP 443, but keep
   TCP 18080 private. If a proxy already owns 443, use that proxy instead of
   starting a second Caddy.
2. In [Google Auth Platform](https://console.cloud.google.com/auth/overview),
   enable the Gmail API, add a test user, and create a **Web application** OAuth
   client. Register the exact redirect:
   `https://auth.stackhub.cloud/oauth/google/callback`.
3. Save the Google Web client credentials on the broker host. The script also
   generates a persistent sealing key. None of these values belong in Git,
   Docker build arguments, labels, or the Inbox deployment.

```sh
git clone https://github.com/Stackhub-cloud/oauth-broker.git
cd oauth-broker
sudo bash setup-credentials.sh
sudo stack deploy github.com/Stackhub-cloud/oauth-broker 127.0.0.1
curl -fsS --retry 30 --retry-all-errors --retry-delay 2 http://127.0.0.1:18080/health
sudo docker compose up -d
curl -fsS --retry 30 --retry-all-errors --retry-delay 2 https://auth.stackhub.cloud/health
```

Caddy obtains and renews a public certificate on TCP 443 using the TLS-ALPN
challenge. The `certificates` Docker volume preserves certificates and the ACME
account across container replacements. This configuration does not listen on
port 80. Keep the broker at one replica so pending OAuth exchanges reach the
same process. Caddy does not log access by default; its runtime log also strips
OAuth callback URLs and authorization headers.

For a local source bundle, use `sudo stack deploy "$PWD" 127.0.0.1` from an
absolute directory path ending in `/oauth-broker`.

## Connect Inbox

Set `INBOX_GOOGLE_BROKER_URL=https://auth.stackhub.cloud` on the broker-enabled
Inbox build, or pass `--broker https://auth.stackhub.cloud` to Inbox's
`prepare_desktop.py configure`. Keep Inbox's own public URL and stable
`AUTH_SECRET`. The Inbox host only needs outbound HTTPS to the broker.

Open Inbox, choose **Connect Gmail**, and approve the Google consent request
with a Google test account. Return to Inbox and verify the mailbox loads.
Reconnect accounts previously linked with Desktop OAuth. A broker restart
interrupts pending consent but preserves refresh handles if the sealing key
is unchanged. Back up `/etc/stackhub-oauth/broker.env` in a secret manager and
never regenerate it casually. Before public use, complete Google's required
Gmail scope verification and describe the broker in that application review.

## Development

```sh
node --test tests/broker.test.mjs
docker build -t oauth-broker:dev .
docker compose config
```

Copyright 2026 Infranet Technologies, PBC. Author: Ashish Thakwani.
Licensed under [BSL 1.1](LICENSE), changing to [MPL 2.0](LICENSE-MPL) after
four years.
