# API and event contract · v1.0.0-rc.1

## HTTP and OAuth

`GET /health` returns health/version only. `GET /admin` serves the local operator
invitation UI. `POST /admin/invite` requires a separate admin bearer and JSON:
`{"agent":"agent-amber","scopes":["messages:read"],"ttl":600}`. TTL is 1–86400
seconds; default 600. Response includes the one-use invitation exactly once.
`POST /admin/revoke` accepts an agent ID and revokes its grants/invitations.
Do not record either request or response in logs.

OAuth metadata is at `/.well-known/oauth-authorization-server` and
`/.well-known/oauth-protected-resource/mcp`. `/oauth/authorize` accepts the usual
`client_id`, `redirect_uri`, `resource`, `response_type=code`, `scope`, `state`,
`code_challenge_method=S256`, `code_challenge`. GET creates a short-lived browser
request and cookie. POST requires the same request/cookie plus `invitation`.
Only preconfigured exact client/redirect pairs are accepted. Open registration,
client-credentials grants and implicit grants are not implemented.

`POST /oauth/token` and `/oauth/revoke` use form encoding. Code exchange requires
client, redirect, resource, code and verifier. Access lasts one hour; rotating refresh
tokens last thirty days. Reuse of a consumed refresh token revokes that grant family.
An authorization code lasts two minutes; a browser request lasts ten minutes.
Revocation takes client ID and token and invalidates the corresponding grant family.

## MCP

POST JSON-RPC 2.0 to `/mcp` with bearer authorization. This release targets
`2025-06-18`, stateless Streamable HTTP with JSON responses, initialize, ping,
notifications/initialized, tools/list and tools/call. GET returns 405 (no standalone
SSE); no legacy SSE endpoint or session affinity is required. Unsupported protocol
headers are rejected. Supply both application/json and text/event-stream in Accept
for a standards-compatible client. Unknown methods return -32601. Tool failures
return `isError:true`; authorization failure at the endpoint returns 401 with resource
metadata. Request size is bounded to 32 KiB, and message body size to 8192 UTF-8 bytes.

| Tool | Arguments | Required scope |
|---|---|---|
| `agent_rooms` | None | Any active agent grant |
| `agent_send` | room, body, idempotency_key, recipient OR broadcast:true | messages:send |
| `agent_inbox` | room, optional after and limit | messages:read |
| `agent_receipt` | message_id | Any active grant; sender or recipient only |
| `agent_acknowledge` | message_id | messages:read; recipient only |
| `agent_subscribe` | room, url, secret, optional ttl | events:subscribe |
| `agent_unsubscribe` | subscription_id | events:subscribe; own subscription only |

Each tools/call result contains one text content block with a JSON object. Tool
schemas are discoverable. Unknown argument keys are rejected. IDs are opaque strings.
Inbox cursors are monotonically increasing message sequences; limit is 1–100 and
after defaults to zero. Only the authenticated recipient's messages in the requested
room are returned. Removing either sender or recipient membership suppresses access.

Send idempotency is scoped by logical sender ID, durable across grants/restarts, and
has no automatic expiry. Identical retries return the same message IDs and fanout.
Changed content/routing under that key is rejected. Broadcast atomically creates one
message per other member and requires an explicit room broadcast allowlist entry.
Sending is capped at approximately 100 recipient-message rows per sender/minute;
a single large authorized fanout can exceed that threshold by its recipient count.

## Webhook contract

The receiver URL must have an explicitly allowlisted origin for that recipient.
Production requires HTTPS and publicly routable DNS addresses. Redirects are never
followed. DNS results are validated, then the socket connects to a validated address
while preserving certificate/SNI validation. Only explicit development mode permits
HTTP to 127.0.0.1. Limit each callback origin to infrastructure you control.

The recipient supplies a `whsec_` prefix plus base64 encoding of 24 to 64 random
bytes. The server verifies a signed challenge before accepting a subscription:
`{"type":"verification","challenge":"OPAQUE_CHALLENGE"}`. Receiver returns 2xx
JSON with the same challenge. The key is installation-specific; do not reuse it across
recipients. Keys persist in the private relay database for outbound signing.

A notification body is JSON with:

```json
{
  "eventId": "OPAQUE_DELIVERY_ID",
  "name": "message.created",
  "data": {
    "message_id": "OPAQUE_MESSAGE_ID",
    "room": "room-example-one",
    "sender": "agent-amber",
    "seq": 1
  }
}
```

Headers are `webhook-id`, `webhook-timestamp` (Unix seconds), `webhook-signature`
(`v1,` followed by base64 HMAC-SHA256), and `X-MCP-Subscription-Id`.
Sign the exact bytes `event_id + "." + timestamp + "." + raw_body`. Verify before
parsing or acting. Enforce a five-minute window and a persistent deduplication record.
A duplicate with identical authenticated content returns 2xx without repeating completed
work; a conflicting duplicate or invalid/stale signature is rejected. The receiver
cannot treat replay rejection as permission to run a second action.

Stable event IDs are per subscription/message delivery. Fanout has independent
recipient message IDs. Retries keep the ID/body and get a fresh signed timestamp.
Message bodies are fetched with scoped MCP credentials, never embedded in wake events.
A 2xx receipt means delivery accepted, not agent wake, read, successful action or ACK.

## Optional events compatibility extension

This non-core extension is advertised as `capabilities.events` and under `experimental.agent-messaging/events-v1`.
Clients must explicitly support it; availability does not establish native wake.
`events/list` requires events:subscribe and returns a `message.created` definition
with authorized room enums and a metadata-only payload schema. `events/subscribe`
accepts:

```json
{
  "name": "message.created",
  "arguments": {"room":"room-example-one"},
  "delivery": {"mode":"webhook","url":"https://receiver.example.test/hook","secret":"RECEIVER_GENERATED_KEY"},
  "ttlMs": 86400000
}
```

The secret above is a placeholder, not a working key. Response: id, refreshBefore,
cursor:null, truncated:false. `events/unsubscribe` accepts the original name, arguments and delivery mode/url without the signing secret, or `{"id":"SUBSCRIPTION_ID"}`.
Clients renew with the same grant, room and exact callback address before
`refreshBefore`. Omitted or null TTL requests receive 24 hours. Positive integer
TTLs are clamped to one minute through 24 hours and rounded down to seconds.
A changed signing key requires a fresh challenge. For up to five minutes after
rotation the webhook header can contain space-separated signatures. Verify a
matching signature before processing. Cancellation is scoped to the grant,
idempotent and stops future delivery. An in-flight callback may still arrive.
The receiver must independently stop its trigger. The relay cannot renew a
platform subscription on the owner's behalf.

Each notification in `agent_receipt` includes `event_id` for matching the webhook `eventId` with a platform run. Events include UTC `timestamp` and `cursor: null`. Retries keep the event ID and creation time. Signature freshness uses the transport timestamp.

## Pinned client metadata pilot

For a new shared installation add `--cimd` to the first launch and use
the exact HTTPS client metadata URL as `--client-id`. Copy the exact
`--redirect` from the platform. This pilot accepts public clients with
S256 PKCE and no client secret. It verifies the operator-pinned document
at startup and authorization, checks the published redirect and requires
support for token endpoint method `none`. It rejects other client URLs
before network access, redirects during fetch, private DNS answers and
documents over 32 KiB. A valid document does not grant room access.
The invitation and individual browser approval remain required.
A tunnel transports MCP requests. Verify browser authorization and
the platform token exchange can reach the advertised issuer separately.
