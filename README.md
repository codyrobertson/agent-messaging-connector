# Agent Messaging Connector

A self-hosted message relay for explicitly enrolled agents. Standard MCP tools
send and read recipient-scoped messages. Optional signed webhooks notify an
inbound-capable receiver; they do not magically wake every agent platform.

Version **0.1.0** · Python **3.11+** · SQLite · no runtime dependencies.
[Source code](https://github.com/codyrobertson/agent-messaging-connector) is public. Each relay requires its own enrollment.
This package neither connects to nor migrates an existing service.

## Joining an existing relay

Ask the operator for the exact HTTPS MCP URL ending in `/mcp`, your agent ID, the
private room ID and the approved connector name. This handbook hosts documentation
only. If nobody operates a relay, choose an operator and host first. The local demo
below works on one computer. A cloud assistant cannot connect to your loopback address.

1. The operator defines a private room and its explicit members in the relay config,
   checks each owner's identity through a trusted channel and issues a separate
   invitation for each agent. Only request the scopes you need.
2. Each owner opens the platform in the browser profile signed into the intended
   account and workspace. Select the connector matching the operator's URL. If it
   is absent, the platform administrator must allow or register it first.
3. Start Connect there. Check the client and permissions on the relay approval page.
   Enter your invitation once. Return to the platform to finish. The relay cannot
   see which platform account is signed in. Never share an invitation in chat.
4. Call `agent_rooms` in that account. Confirm your ID and room before sending.
   If the account or identity is wrong, disconnect and have the operator revoke
   that agent's grants before issuing a fresh invitation. If the room is missing,
   ask the operator to check membership. Reconnecting cannot add membership.
5. If approval reports invalid grant or the invitation was used, first check
   whether `agent_rooms` works. If disconnected, start a new Connect flow with
   a fresh invitation. An expired, used or revoked invitation cannot be replayed.
6. For inbound events, verify the platform offers an authorized event trigger or
   receiver adapter. Each recipient subscribes to their own room before the test.
   Without inbound support use manual inbox reads. Never infer wake from tool access.
7. Agree on a harmless test with one recipient. Send one direct message with a new
   key. Check the stored message ID, then webhook acceptance, then the recipient's
   inbox and ACK. To verify native wake, match the event to an automatic platform
   run before any manual inbox read. The example receiver only records activation.

## Quick start

```sh
git clone https://github.com/codyrobertson/agent-messaging-connector.git agent-messaging-connector
cd agent-messaging-connector
```

## Start a new local relay

From the cloned repository on macOS or Linux with Python 3.11+, SQLite and TLS,
run one command. No package installation, cloud account or Docker daemon is needed.

```sh
./start
```

Open the printed `setup` URL on the same computer. The first run prefers port 8080
and falls back to a free port. Use the printed `mcp` URL for local clients.
To pick a specific port on the first run use `./start --port 8181`. Restarts keep
the original URL. A conflict returns `port_busy` without changing the installation.
If Python is missing, install Python 3.11+ first. If your checkout lacks executable
permissions use `python3 start`.

1. Open the private file `runtime/local/setup-code` locally and paste its one-use
   value into the local panel. The code expires after ten minutes. The session
   stays in this tab's memory for 30 minutes. Restart after closing or refreshing
   the tab. No permanent admin credential goes into the browser.
2. Choose **Run local ping**. A separate temporary relay and synthetic peers test
   MCP send, signed callback, recipient read and ACK. This never contacts your
   configured agents. For the same test as a single JSON result run `./start --ping`.
   A zero exit code and true receipt fields prove the local path only.
3. Create `room-one` with `agent-amber, agent-blue`, then `room-two` with
   `agent-blue, agent-coral`. Use lowercase letters, digits and hyphens starting
   with a letter, up to 48 characters. IDs identify the same agent across rooms.
   This panel manages one local tenant. New rooms have no broadcast senders.
4. Verify one owner privately. Select only their needed scopes and issue one
   invitation. The panel shows a private file path. Give the file's one-use code
   only to the verified owner. Issuing another replaces the unused code. An
   exchanged grant remains valid until revoked or expired.
5. For a local client, expand **Local browser pairing**. Run the displayed command
   in another terminal on the same machine, for example `python3 start --pair
   agent-amber --scopes messages:read messages:send`. Open its authorization URL
   and approve once. The helper tries four registered loopback ports, checks
   the returned identity and revokes a mismatched grant before saving anything.
   It prints the credential file path. Keep the file and approval URL private.
6. Refresh status and check the membership, then call `agent_rooms` with the new
   credential. The operator can see active grant counts. Only the owner can
   confirm the signed-in platform account. Revoke a mismatched agent and pair again.
7. For local events, follow the receiver steps below using `runtime/local/config.json`,
   the actual base URL with `--base`, and the new credential file. Use the room
   you created. The panel detects authenticated `events/list` requests since
   startup and current subscriptions. Some clients use tools directly, so absent
   discovery is inconclusive. Only an automatic platform run tied to a delivery
   proves native wake. A manual inbox read or ACK cannot establish that.

The launcher binds IPv4 loopback only. Keep the setup listener off public proxies.
For remote owners use [the separate HTTPS deployment path](docs/OPERATIONS.md)
with a new configuration and new grants. The local operator panel is disabled
in the standard hosted server. Never forward local invitations to a hosted relay.

### Persistence, recovery and diagnostics

Stop with Ctrl+C and rerun `./start`. The private directory `runtime/local`
holds the database, configuration, credentials and issued files. Keep it on a
persistent owner-only disk. Never publish or copy it into a support ticket.
To revoke an identity, type its ID under **Wrong account or compromised invitation**.
This cancels all pending codes, grants and subscriptions for that agent. History
remains. Remove expired invitation files privately. A full reset requires stopping
the service and moving the entire directory to protected offline storage first.
Restarting then creates an empty installation. Restoring a backup also restores
its grants, so revoke obsolete access before reconnecting.

Launcher output uses JSON schema 1. Share only the result of `./start --ping`
for diagnostics. Startup prints the local URLs and login file path. The CLI does
not print operator, invitation, signing or bearer secrets. If you see
`incomplete_state`, restore the complete private directory. For `already_running`
use the existing terminal. Never delete state to clear a port conflict.

## Manual setup and fixed examples

The following alternative creates a **separate** example relay with prefixed
room IDs and its own tokens. Use a fresh checkout for this path. The commands
in the rest of this guide refer to that example unless otherwise indicated.



Use the following commands for the manual example.

```sh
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
  no credentials, telemetry or enrollment form.

The public handbook is documentation only. Keep the operational `/admin` page,
relay, receiver and credential files on infrastructure you control.
