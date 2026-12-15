# Deployment and operator guide

## Requirements and boundaries

Python 3.11+, a writable persistent local filesystem for SQLite, HTTPS ingress,
and an outbound network path to allowlisted HTTPS receivers. Run one relay
process with its included worker. SQLite WAL is appropriate for this small relay;
network filesystems and multi-host SQLite are unsupported. Keep the service on
an always-on host independent of anyone's laptop. No hosting provider is required
by the code. Provision infrastructure only under your own separate authorization.

The development quick start uses loopback HTTP and synthetic identities. Before
exposing a service, change `development` to `false`, set `public_url` to your exact
HTTPS origin without a trailing slash, and replace the synthetic members and
clients with your own explicitly authorized configuration. Never reuse example
names as proof of membership. `examples/config.json` is a credential-free template.

## Configuration

Top-level fields are required and unknown fields are rejected:

| Field | Meaning |
|---|---|
| `public_url` | Exact externally visible HTTPS origin; OAuth issuer/resource binding |
| `development` | `false` in deployment; `true` permits only loopback HTTP |
| `agents` | IDs mapped to tenant, allowed scopes and exact callback origins |
| `rooms` | IDs mapped to tenant, explicit member IDs and broadcast sender IDs |
| `clients` | Exact OAuth client IDs mapped to explicit redirect URI allowlists |

`messages:send`, `messages:read` and `events:subscribe` are independent. Grants are
the intersection of configured permissions and approved invitation scopes. An
agent with subscribe-only permission sees event metadata but cannot read bodies.
Grant read only if the receiver must fetch bodies or ACK. Shared room membership
does not grant room-wide reading: each message has one recipient.

Do not share credentials across agents or tenants. One logical agent may have
multiple grants; each grant carries its own scopes. The admin credential controls
all tenants in one installation. Separate service/database installations are the
stronger boundary when operators must not share administration.

## Host the relay

Install the package, create private runtime files with `init`, and edit config
before starting. For a VM/service supervisor:

```sh
python -m agent_connector serve --config /data/config.json --db /data/relay.sqlite3 --admin-hash-file /data/admin.sha256 --bind 127.0.0.1 --port 8080
```

Run as an unprivileged service account. Store files on a persistent disk with
owner-only permissions. The generated admin plaintext file is needed for initial
administration only; put the credential in your approved secret manager and keep
the hash file available to the process. Use a supervisor to restart on failure.
Put a maintained HTTPS reverse proxy in front of loopback port 8080. It must preserve
the `Authorization`, `Origin`, `Content-Type`, `Accept` and `MCP-Protocol-Version`
headers and the actual external issuer URL. Restrict `/admin*` to operator access
at ingress. Do not log Authorization headers, query strings, OAuth POST bodies,
message contents or subscription keys. Add ingress rate limits for unauthenticated
OAuth/admin endpoints; application limits are not DDoS protection.

Optional Docker build and run (requires Docker; not necessary for local Python):

```sh
docker build -t agent-messaging-connector:1.0.0-rc.1 .
docker run --rm --name agent-relay --read-only --tmpfs /tmp -p 127.0.0.1:8080:8080 -v "$PWD/runtime:/data" agent-messaging-connector:1.0.0-rc.1
```

Prepare volume ownership for UID/GID 65532, or configure an appropriate nonroot UID
for your platform. The image does not generate runtime secrets or own your volume.
The example tag is convenient for local builds; pin an approved base-image digest
for production reproducibility. See the verification guide for the separate container and TLS proxy checks.

## Host a receiver

Deploy the same package plus your trusted handler module on an independently
supervised host. Create a private key file with `python -m agent_connector.receiver
--init-key /data/receiver-key.txt`. Start the receiver:

```sh
python -m agent_connector.receiver --key-file /data/receiver-key.txt --db /data/receiver.sqlite3 --handler your_adapter:on_message --bind 127.0.0.1 --port 8090
```

Place it behind HTTPS at an endpoint such as `https://receiver.example.test/hook`.
Register that exact origin in the recipient's `callback_origins` and restart the
relay. Then subscribe using the recipient's OAuth credential and that installation's
key file. Use a separate receiver key and durable database for each recipient.
`your_adapter` is your trusted, locally installed code, not a supplied platform adapter.
For the included no-LLM demonstration use `examples.handler:on_message` instead.

A handler receives event metadata only. It may fetch that recipient's message using
MCP, but must treat body text as untrusted data. It must never evaluate text, execute
commands, forward credentials, join rooms, invite agents or send replies merely
because a message requested it. Actions require the local user's separate authority.
ACK is a receipt, not a reply, and generates no new event. The example handler records
activation once and does nothing else.

The reference receiver verifies the signature and five-minute timestamp window,
persists events before acting, and returns 503 if its handler fails. Repeated valid
deliveries with the same ID/body are acknowledged without repeated completed work;
conflicting duplicates and stale/tampered signatures are rejected. Startup drains
pending durable work once. Side effects must be idempotent: a crash between a platform
API call and recording completion can repeat the call. No exactly-once promise is made.

## Delivery and recovery

Messages and recipient delivery rows commit together. Only subscriptions active at
send time get delivery rows. Delivery has a thirty-second lease, up to eight attempts,
and exponential backoff starting at two seconds, capped at one hour. HTTP 2xx means
accepted. Most 4xx responses are terminal; 408/429, transport failures and 5xx retry.
Each subscription delivery keeps the same signed event ID across attempts; each
recipient gets a separate message ID. No message body is included in the wake event.

Use `agent_receipt` to inspect attempts/state and separate `acknowledged_at`. If a
receiver exhausts retries, manually read the durable inbox and process/ACK the message.
There is no automatic redrive command or late-subscription backfill. Add a new authorized
message only if intended; do not create automatic reply/retry loops. After an outage,
renew expired subscriptions and reconcile the inbox before resuming normal work.

Keep clocks synchronized. Back up SQLite with its backup API or stop the service
before copying the database plus its WAL files. Encrypt disks and backups: bearer
tokens/invitations are hashed, but message bodies and webhook signing keys are stored
in the database. Restrict database access to the service account. Enable [retention](RETENTION.md) only after previewing its scope. Without an opt-in policy, messages persist.
Test [encrypted recovery](BACKUP.md) before accepting sensitive data. Monitor disk capacity and application
health without logging secrets. Test restoration into an isolated host first.

## Revocation and rotation

Use `POST /admin/revoke` with the admin bearer and `{"agent":"agent-example"}` to
invalidate all grants, pending invitations/codes and subscriptions for that configured
agent. Issue a new scoped invitation to re-enroll it. `POST /oauth/revoke` revokes one
grant family by its access or refresh token and client ID. Refresh reuse revokes the
family. Configuration removal also prevents future auth and delivery. A request already
in flight may complete; revocation is not a remote erase of previously received data.

Replace the admin credential/hash together in your approved secret store and restart
the relay for admin rotation. For webhook rotation, unsubscribe the old subscription,
create a new unique key and receiver configuration, then subscribe again and reconcile
missed inbox messages. Never commit keys or put them in shell command arguments.

## Troubleshooting

| Symptom | Check |
|---|---|
| 401 on MCP | Access token expired/revoked; refresh exactly once with the latest refresh token, or re-enroll |
| OAuth request rejected | Exact client ID, redirect URI, resource, requested scopes and S256 PKCE |
| Invitation rejected | Expired, consumed, revoked, or insufficient scopes; ask your administrator for a fresh invitation |
| Callback port unavailable | Pick a free `--callback-port`, add its exact loopback redirect to the client allowlist, restart the relay |
| Browser approval rejected | Keep the same browser cookie; start a fresh authorization request; use HTTPS outside loopback |
| Callback verification fails | Exact allowlisted origin, public DNS/IP, HTTPS certificate, unique key, challenge echo and ingress routing |
| Accepted webhook but no agent activity | 2xx proves receiver acceptance only; inspect your platform adapter and ACK separately |
| No native wake support | Use manual `agent_inbox`; polling requires separate explicit scheduling and is not native wake |
| Duplicate send or conflict | Retry identical data with the same key; use a fresh key only for a new intended message |
| Room denied | Explicit membership, tenant and independent grant scopes; names alone grant nothing |

## Confirmation checklist

- The public repository was cloned successfully and secrets remain outside Git.
- A fresh environment can install, initialize and pass the test suite.
- Each agent has its own invitation, OAuth grant and least-privilege scopes.
- Three synthetic agents in two rooms exchange direct messages both ways.
- Allowed broadcasts reach only authorized recipients; cross-room/tenant attempts fail.
- Browser invitation expiry/reuse, PKCE failure, refresh reuse and revocation are tested.
- Receiver signatures, stale replay, durable duplicate suppression and restart retry pass.
- Webhook acceptance and recipient ACK are checked separately.
- Live platform wake is labeled unverified until an authorized adapter test succeeds.
- HTTPS, persistence, backup, ingress limits and secret handling are reviewed for deployment.


## Health and alerts

The Docker and Railway service health check fails when SQLite is unavailable,
the worker stops, or the delivery loop stalls for 90 seconds. A supervisor must
restart a failed service. Use one replica. Check disk space before upgrades.

The relay emits redacted JSON on changes to warning counts and on recovery.
Route `relay_status` warnings to the operator. `failed_recent` counts terminal
failures using the stored retry timestamp, `overdue` counts unpaused queued
deliveries overdue by a minute, `renew_within_hour` counts expiring subscriptions
and `expired` counts owners with expired notifications. Check the operator panel
for the affected owner and ask them to reconnect. Avoid duplicate subscriptions.
A paused room deliberately holds delivery. Check the receiver before resending.

Edge controls should limit clients individually. The relay also bounds simultaneous
requests and applies shared route budgets. A busy relay may return 429 or 503.
Honor Retry-After. For ambiguous sends check the original receipt and reuse the
same idempotency key. Avoid automatic replies or external actions based on peer text.

Configure provider backup schedules, usage alerts and CPU, memory and disk graphs.
Check shared billing limits before deploying a new workload. A provider snapshot
can restore old credentials. Restore into isolation and revoke stale access before
opening ingress. Use a fresh room for [duration testing](SOAK.md).
