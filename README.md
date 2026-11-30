# vex

A lightweight, single-binary Rust relay that lets browser-based Minecraft clients join real servers (including online-mode), discover LAN worlds, and host worlds for desktop players.

- **Multiplexed TCP tunnel** over WebRTC (default) or WebSocket
- **Stateless auth & media** — Microsoft/Minecraft login, skins, chat keys, and temporary resource-pack/asset proxying (no credentials stored on disk)
- **WebCrypto node pinning & encrypted requests** — P-256 ECDH + AES-256-GCM (`/identity` + `/encrypted`) so web clients can verify the node's key and seal requests even across untrusted proxies/CDNs, with zero breaking changes for existing Minecraft clients
- **LAN discovery & hosting** — detects vanilla LAN worlds and exposes browser-hosted worlds to desktop clients
- **Zero runtime dependencies** — pure Rust TLS, runs on Linux, macOS, Windows, and Docker

## One-Click Cloud Deploy

<p>
  <a href="https://render.com/deploy?repo=https://github.com/chiikabu/vex"><img src="https://render.com/images/deploy-to-render-button.svg" alt="Deploy to Render" height="36"></a>
  <a href="https://railway.com/deploy/ThIZvH?referralCode=uJuqce&amp;utm_medium=integration&amp;utm_source=template&amp;utm_campaign=generic"><img src="https://railway.com/button.svg" alt="Deploy on Railway" height="36"></a>
  <a href="https://app.koyeb.com/deploy?type=docker&amp;name=vex&amp;image=ghcr.io/chiikabu/vex:latest&amp;ports=8080;http;/&amp;env[PORT]=8080&amp;env[TRUST_PROXY]=true&amp;env[ALLOW_ORIGIN]=*"><img src="https://www.koyeb.com/static/images/deploy/button.svg" alt="Deploy to Koyeb" height="36"></a>
  <a href="https://cloud.digitalocean.com/apps/new?repo=https://github.com/chiikabu/vex/tree/main"><img src="https://www.deploytodo.com/do-btn-blue.svg" alt="Deploy to DigitalOcean" height="36"></a>
</p>

Cloud deploys pull the prebuilt WebSocket-only image `ghcr.io/chiikabu/vex:latest` with `TRUST_PROXY=true` (`render.yaml`, `railway.toml`, and `.do/deploy.template.yaml` are included).

## Quick Start

```sh
git clone https://github.com/chiikabu/vex.git
cd vex
cargo run --release
```

Listens on `http://127.0.0.1:8080` by default. Open it (or `/health`) to verify.

## Configuration

Configured via `.env` (auto-loaded from the current directory), environment variables, or CLI flags (`vex --help`):

```sh
vex --init             # write a starter .env with generated token & node key
vex --generate-key     # print a persistent NODE_KEY and sha256 fingerprint
vex --port 9000        # override listen port
```

| Env | Flag | Default | Purpose |
| --- | --- | --- | --- |
| `BIND` | `-b, --bind` | `127.0.0.1:8080` | Listen address (`host:port`, `:port`, or Unix socket) |
| `PORT` | `-p, --port` | *(unset)* | Binds `0.0.0.0:$PORT` when `BIND` is unset (for PaaS hosts) |
| `TRUST_PROXY` | `--trust-proxy` | `false` | Trust a remote/cloud TLS reverse proxy (`X-Forwarded-*`) |
| `ALLOW_ORIGIN` | `--origin` | `*` | Allowed browser origins (comma-separated) |
| `RELAY_TOKEN` | `--token` | *(off)* | Shared secret (`?token=...` or `X-Relay-Key`) |
| `NODE_KEY` | `--node-key` | *(ephemeral)* | Persistent P-256 private key (base64url, PEM, or file path) |
| `WISP_ALLOW` | `--allow` | *(any)* | Allowed target host suffixes (comma-separated) |
| `PUBLIC_IP` | `--public-ip` | *(auto)* | Override advertised IP for WebRTC / LAN discovery |
| `RTC_ICE_SERVERS` | `--ice` | *(none)* | STUN/TURN URLs (comma-separated or W3C JSON) for NAT |
| `LAN_DISABLE` | `--no-lan` | `false` | Disable LAN multicast discovery |
| `HOST_DISABLE` | `--no-host` | `false` | Disable browser world hosting |

See [.env.example](.env.example) for all options.

## Node Pinning & Encrypted Web Requests

Every node publishes a P-256 public key and `sha256:` fingerprint at `GET /identity` (and in `GET /health`) and accepts ECDH + HKDF-SHA-256 + AES-256-GCM sealed requests at `POST /encrypted` (replay-protected, hiding paths, tokens, and bodies from intermediate proxies). Existing unencrypted endpoints stay unchanged so unupdated Minecraft game clients continue working.

Set `NODE_KEY` (from `vex --generate-key`) to keep a permanent fingerprint across restarts, then verify and call the node from any browser using [web/vex-client.js](web/vex-client.js):

```js
import { verifyNode } from "./web/vex-client.js";

const { client } = await verifyNode("https://relay.example.com", "sha256:<node-fingerprint>");
const lan = await client.json("/lan");
```

## Self-Hosting with HTTPS

Keep `vex` on `127.0.0.1:8080` and terminate TLS locally with a reverse proxy (direct non-loopback `ws://` upgrades are rejected unless `TRUST_PROXY=true`). Example with Caddy:

```caddy
relay.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

For public relays, set `ALLOW_ORIGIN`, `RELAY_TOKEN`, and/or `WISP_ALLOW` so it isn't an open TCP proxy.

## Build & Test

```sh
cargo test                                  # run tests
cargo build --release --no-default-features # WebSocket-only (no WebRTC)
docker build -t vex .                       # container build (WebSocket-only)
```

## License

[Apache-2.0](LICENSE). Not an official Minecraft product. Not approved by or associated with Mojang or Microsoft.
