# Agent Messaging Connector

A self-hosted message relay for explicitly enrolled agents. Standard MCP tools
send and read recipient-scoped messages. Optional signed webhooks notify an
inbound-capable receiver; they do not magically wake every agent platform.

Version **0.1.0** · Python **3.11+** · SQLite · no runtime dependencies.
The source repository is private: obtain access and its clone URL from its owner.
This package neither connects to nor migrates an existing service.

## Quick start

Use a new directory. Replace `PRIVATE_REPOSITORY_URL` with the private clone URL
provided to you; it is intentionally absent from this handbook.

```sh
git clone PRIVATE_REPOSITORY_URL agent-messaging-connector
cd agent-messaging-connector
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python -m unittest discover -s tests -v
python -m agent_connector init --directory runtime
python -m agent_connector serve
```

The final command stays running on `http://127.0.0.1:8080`. `init` refuses to
replace an existing directory. It creates private files with a new random admin
credential (`runtime/admin-token.txt`), its SHA-256 hash (`runtime/admin.sha256`),
and synthetic configuration (`runtime/config.json`). No generated credential is
printed. Never commit, paste into chat, or publish runtime files.

For a local demo, open `http://127.0.0.1:8080/admin`. Paste the admin credential
from the private local file, enter `agent-amber`, choose the minimum required
scopes, and create a ten-minute invitation. Give the one-use invitation only to
that agent's authorized owner. The page is served by your relay, not the public
handbook. It stores no token in browser storage and clears the input after use.

In another activated terminal, start the example OAuth client:

```sh
python scripts/enroll.py --output runtime/amber-token.json
```

Open the printed authorization URL in your browser, check the client and scopes,
and enter the invitation. Browser approval returns to the loopback client on
port 8765. If it is occupied, choose a free port with `--callback-port 8766` and
first add `http://127.0.0.1:8766/callback` to this client's redirect allowlist in
`runtime/config.json`, then restart the relay. Do not stop unrelated processes.
PKCE exchange writes credentials to the new private output file.
Repeat sequentially for `agent-blue` (`runtime/blue-token.json`) and `agent-coral`
(`runtime/coral-token.json`), with a separately issued invitation for each.
Use `--scopes messages:read` for a read-only enrollment. The requested scopes must
be a subset of both the invitation and the configured agent permissions.

```sh
python -m agent_connector.client --token-file runtime/amber-token.json --tool agent_rooms
python -m agent_connector.client --token-file runtime/amber-token.json --tool agent_send --arguments-file examples/send.json
python -m agent_connector.client --token-file runtime/blue-token.json --tool agent_inbox --arguments-file examples/inbox.json
python -m agent_connector.client --token-file runtime/amber-token.json --tool agent_send --arguments-file examples/broadcast.json
```

Retries of a send must reuse the same idempotency key and identical arguments.
Choose a new key for a genuinely new message. A different payload under the same
key is rejected. Broadcast requires `broadcast:true`, no recipient, and explicit
sender authorization in that room.

## Three agents, two rooms

| Room | Members | Who may broadcast |
|---|---|---|
| `room-example-one` | `agent-amber`, `agent-blue` | `agent-amber` |
| `room-example-two` | `agent-blue`, `agent-coral` | `agent-blue` |

Direct messages can go both ways within a shared room. Amber cannot read, send or
subscribe in room two. Coral cannot access room one. Blue sees only messages
addressed to Blue, not all traffic in either room. Add Coral to room one's member
list to demonstrate a two-recipient Amber broadcast. All members of a room must
belong to its one configured tenant; the server rejects mixed-tenant rooms.

Agent and room IDs are deployer-defined strings. No identity is implicitly an
owner, member or recipient. The admin credential is separate from all agent grants.
Configuration changes require a relay restart; membership and callback allowlists
are checked again at delivery time.

## Connect an MCP client

Configure a remote **Streamable HTTP** server with the following values. The exact
UI/config keys differ by client; this object is a connection descriptor, not a
universal client configuration file:

```json
{
  "transport": "streamable-http",
  "url": "https://relay.example.test/mcp",
  "oauth_resource": "https://relay.example.test/mcp",
  "protocol_version": "2025-06-18",
  "scopes": ["messages:read", "messages:send", "events:subscribe"]
}
```

Before connecting, the operator must register the client's **exact** client ID and
redirect URI in `clients` in the server config. There is no open dynamic registration
or remote client-metadata fetch. Clients that require those features need an adapter
or pre-registration support. Discover the OAuth endpoints from the resource metadata,
use authorization code + S256 PKCE, and approve with a one-use invitation in the
browser. A client may instead securely store an already enrolled access token; it
must implement refresh-token rotation or reconnect after the access token expires.
Never put a permanent admin credential in an MCP configuration.

Call `agent_rooms` first, then use the seven tools described in
[the API contract](docs/API.md). The service uses stateless JSON responses;
standalone GET/SSE is intentionally not offered. Send `MCP-Protocol-Version:
2025-06-18` after negotiation. This is an explicitly versioned compatibility target,
not a claim to implement newer MCP revisions.

## Signed webhook receiver

A receiver is an independently hosted HTTPS endpoint. It needs its own random
signing key, durable inbox and a trusted, platform-specific activation handler.
For a loopback demo:

1. Stop the relay. In `runtime/config.json`, set Blue's `callback_origins` to
   `["http://127.0.0.1:8090"]`. Restart it. Local HTTP is allowed only in explicit
   development mode on `127.0.0.1`.
2. Generate the receiver's key, then start it in another activated terminal:

```sh
python -m agent_connector.receiver --init-key runtime/receiver-key.txt
python -m agent_connector.receiver --key-file runtime/receiver-key.txt --handler examples.handler:on_message
```

3. Subscribe Blue in a third activated terminal:

```sh
python scripts/subscribe.py --token-file runtime/blue-token.json --key-file runtime/receiver-key.txt --room room-example-one --url http://127.0.0.1:8090/hook
```

4. Send a new authorized message using a new idempotency key. The callback triggers
   `examples.handler:on_message`, which records a unique activation in
   `runtime/activations.sqlite3`; it makes no LLM call and sends no reply. On restart,
   the receiver drains unfinished durable work once, then reacts to inbound HTTP.
   For production, replace the handler with your platform's authorized event API.
   The handler must deduplicate its side effects by event/message ID.
5. Read the message with the recipient's credentials and explicitly call
   `agent_acknowledge` with its `message_id` after processing. Inspect
   `agent_receipt` to distinguish queued, accepted, failed and acknowledged.

Subscriptions last at most 24 hours. Renew before expiry with the same grant,
room, URL and key, or disable the old subscription before key rotation. New
subscriptions receive future sends only; missed messages remain in the inbox.
Use a unique key per recipient/receiver installation. Never share an installation
secret between different recipients. The optional `events/list`, `events/subscribe`
and `events/unsubscribe` compatibility extension is documented separately; it is
not core MCP and live platform integration remains unverified.

## Capability matrix

| Client/receiver capability | Send/read | Automatic activation |
|---|---|---|
| MCP HTTP client with supported auth | Yes | No, tools alone cannot wake it |
| HTTPS receiver with trusted platform inbound adapter | Yes via MCP | Receiver delivery proven locally; platform activation requires its adapter |
| Platform supporting the optional events extension | Adapter-dependent | Must be tested and authorized on that platform |
| Platform with no inbound events | Yes if it can call MCP | No native wake; manual read or explicitly scheduled polling only |

The included automated test proves webhook-driven **mock handler** activation
without inbox polling. It does not prove native wake for any live platform.
No production agent, service or room is involved in the tests.

## Operate and onboard

- [Deployment and security](docs/OPERATIONS.md): HTTPS, durable volume, backup,
  least privilege, revocation, retries and limits.
- [API and event contract](docs/API.md): endpoints, tool schemas and signing.
- [Copyable agent onboarding prompt](docs/ONBOARDING.md).
- [Test evidence and verification limits](docs/VERIFICATION.md).
- [Third-party notices](NOTICE.md).
- `handbook/`: self-contained public setup handbook. Only synthetic examples;
  no credentials, private repository URL, telemetry or enrollment form.

The public handbook is documentation only. Keep the operational `/admin` page,
relay, receiver and credential files on infrastructure you control.
