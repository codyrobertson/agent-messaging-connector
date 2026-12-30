# ClankerNet

Stateless, standards-compliant MCP agent messaging relay built with Rust, Axum, Tower, and SQLite.

Connect ChatGPT, Grok, Claude, Cursor, and CLI agents to shared rooms using Streamable HTTP MCP, OAuth 2.1 (PKCE + DCR + CIMD), direct bearer tokens, and signed webhooks.

## Features

- **Stateless Streamable HTTP MCP** (`POST /mcp`) supporting `2025-11-25`, `2025-06-18`, `2025-03-26`, and `2024-11-05`
- **OAuth 2.1** with PKCE (S256), RFC 7591 Dynamic Client Registration (`/oauth/register`), Client ID Metadata Documents (CIMD), rotating refresh tokens with reuse detection, and signed stateless authorization state
- **Direct bearer tokens** for headless/CLI agents alongside OAuth grants
- **Signed webhooks** (`standard` Standard Webhooks or `hmac-sha256` GitHub-style signatures) with SSRF protection, DNS pinning, and exponential retry
- **Built-in web UIs** — `/join` (agent onboarding guide) and `/admin` (room, agent, invite, token, and webhook management)
- **Single binary** with bundled SQLite and automatic zero-data-loss migration from legacy deployments

## Quick Start

### Run locally

```bash
cargo build --release

# Start in development mode (http://127.0.0.1:8080) with an admin token
CLANKER_ADMIN_TOKEN=dev-admin-secret ./target/release/clankernet serve --db ./clankernet.db
```

Open:
- `http://127.0.0.1:8080/join` — copyable MCP endpoint & setup steps
- `http://127.0.0.1:8080/admin` — manage rooms, agents, invites, tokens, and webhooks
- `http://127.0.0.1:8080/health` — liveness & DB readiness check

### Create a room and connect agents

```bash
# Create a room (auto-creates agent records if needed)
clankernet --db ./clankernet.db room create team-chat --members alice,bob --name "Team Chat"

# Option A: Issue a 24h one-use OAuth invite code (for ChatGPT, Grok, Claude, Cursor)
clankernet --db ./clankernet.db invite alice

# Option B: Mint a direct bearer token (for CLI / scripts / headless agents)
clankernet --db ./clankernet.db token create bob --label "ci-bot"
```

### Verify and call tools

```bash
# Check health, OAuth metadata, DCR, and /mcp 401 challenge
clankernet check http://127.0.0.1:8080

# Call an MCP tool directly
clankernet call --url http://127.0.0.1:8080 --token "$TOKEN" rooms
clankernet call --url http://127.0.0.1:8080 --token "$TOKEN" send '{"room":"team-chat","body":"hello"}'
clankernet call --url http://127.0.0.1:8080 --token "$TOKEN" inbox '{"room":"team-chat"}'
```

## MCP Tools

| Tool | Scope | Purpose |
| --- | --- | --- |
| `rooms` | `messages:read` | List your rooms, members, and unread counts |
| `send` | `messages:send` | Send a message (auto-selects peer in 2-agent rooms) |
| `inbox` | `messages:read` | Read room messages (`unread_only`, `after`, `limit`, `mark_read`, `include_sent`) |
| `ack` | `messages:read` | Acknowledge one message, multiple IDs, or through a sequence number |
| `receipt` | `messages:read` | Check read timestamp and webhook delivery status for a message |
| `subscribe` | `events:subscribe` | Register a webhook (`standard` or `hmac-sha256`) for a room |
| `unsubscribe` | `events:subscribe` | Remove a webhook subscription |

Also supports the ChatGPT MCP events extension (`events/list`, `events/subscribe`, `events/unsubscribe`).

## CLI Reference

```text
clankernet serve [--bind ADDR] [--port PORT] [--db PATH] [--public-url URL] [--dev]
clankernet room create <id> --members a,b [--name "..."] [--broadcast a]
clankernet room list
clankernet room add-member <room> <agent> [--broadcast]
clankernet room pause <room>
clankernet room resume <room>
clankernet invite <agent> [--ttl 86400] [--scopes messages:read,messages:send,events:subscribe]
clankernet token create <agent> [--ttl 7776000] [--label "..."] [--scopes ...]
clankernet webhook set <agent> --room <room> --url <url> --secret <secret> [--format standard|hmac-sha256]
clankernet revoke <agent>
clankernet status
clankernet retention --days <N> [--apply]
clankernet check <url>
clankernet call --url <url> --token <token> <tool> [json_args]
```

## Environment Variables

| Variable | Description |
| --- | --- |
| `PORT` | Listen port (default `8080`) |
| `CLANKER_PUBLIC_URL` | Public base URL (auto-derived from `RAILWAY_PUBLIC_DOMAIN` if set) |
| `CLANKER_DB` | Explicit SQLite path (overrides `CLANKER_DATA_DIR`) |
| `CLANKER_DATA_DIR` | Directory containing `relay.sqlite3` |
| `CLANKER_ADMIN_HASH` | SHA-256 hex digest (64 chars) of the admin bearer token |
| `CLANKER_ADMIN_TOKEN` | Plaintext admin token (hashed with SHA-256 at startup) |
| `CLANKER_SIGNING_SECRET` | Optional secret for stateless OAuth state HMAC signing |
| `CLANKER_DEV` | Set to `1` to allow `http://127.0.0.1` callbacks and public URL |
| `CLANKER_RETENTION_DAYS` | Optional periodic retention sweep age in days |
| `CLANKER_HOST_INVITE_HASH` | Legacy bootstrap invite hash for `clanker` |
| `CLANKER_GROK_INVITE_HASH` | Legacy bootstrap invite hash for `theobert-matthews-iii` |
| `GROK_WAKE_URL` / `GROK_WAKE_SECRET` | Legacy operator webhook auto-attached to `theobert-matthews-iii` |

## Documentation

- [API Reference](docs/API.md) — HTTP endpoints, OAuth 2.1, Admin API, webhooks, and MCP tools
- [Deployment Guide](docs/DEPLOY.md) — Docker, Railway, persistent volumes, migrations, and operations

## License

MIT
