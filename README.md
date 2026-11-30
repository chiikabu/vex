# vex

Single-binary Rust relay for browser-based Minecraft clients — multiplexed TCP over WebRTC/WebSocket, stateless Microsoft/Minecraft auth, LAN discovery & world hosting, and WebCrypto node pinning (`/identity` + `/encrypted`).

## Deploy

[![Deploy to Render](https://img.shields.io/badge/Render-1F2328?style=for-the-badge&logo=render&logoColor=A855F7)](https://render.com/deploy?repo=https://github.com/chiikabu/vex)
[![Deploy on Railway](https://img.shields.io/badge/Railway-1F2328?style=for-the-badge&logo=railway&logoColor=white)](https://railway.com/deploy/ThIZvH?referralCode=uJuqce&utm_medium=integration&utm_source=template&utm_campaign=generic)
[![Deploy to Koyeb](https://img.shields.io/badge/Koyeb-1F2328?style=for-the-badge&logo=koyeb&logoColor=12B886)](https://app.koyeb.com/deploy?type=docker&name=vex&image=ghcr.io/chiikabu/vex:latest&ports=8080;http;/&env%5BPORT%5D=8080&env%5BTRUST_PROXY%5D=true&env%5BALLOW_ORIGIN%5D=*)
[![Deploy to DigitalOcean](https://img.shields.io/badge/DigitalOcean-1F2328?style=for-the-badge&logo=digitalocean&logoColor=0080FF)](https://cloud.digitalocean.com/apps/new?repo=https://github.com/chiikabu/vex/tree/main)

## Quick Start

```sh
git clone https://github.com/chiikabu/vex.git
cd vex
cargo run --release
```

Listens on `http://127.0.0.1:8080`. Or with Docker:

```sh
docker run -p 8080:8080 ghcr.io/chiikabu/vex:latest
```

## Config

Auto-loads `.env`, env vars, or CLI flags. Run `vex --init` for a starter `.env`, or see [.env.example](.env.example) / `vex --help`.

For public deployments, set `ALLOW_ORIGIN`, `RELAY_TOKEN`, and/or `WISP_ALLOW` (and `TRUST_PROXY=true` behind a remote TLS proxy).

## Node Pinning

Nodes publish a P-256 public key at `/identity` and accept AES-256-GCM sealed requests at `/encrypted` without breaking existing plaintext clients. Set `NODE_KEY` (`vex --generate-key`) to keep a fixed fingerprint, then use [web/vex-client.js](web/vex-client.js):

```js
import { verifyNode } from "./web/vex-client.js";

const { client } = await verifyNode("https://relay.example.com", "sha256:<fingerprint>");
const lan = await client.json("/lan");
```

## License

[Apache-2.0](LICENSE). Not an official Minecraft product. Not approved by or associated with Mojang or Microsoft.
