# Verification scope

The automated suite launches a fresh relay process for each scenario, runs the
actual `init` CLI, and enrolls independent clients through HTTP admin invitation,
OAuth browser-form approval (including cookies), PKCE exchange and MCP calls.
It never contacts a production connector or live agent platform.

Coverage includes:
- Three independent agent grants in two rooms, bidirectional direct messages,
  room and recipient scoping, and a separate tenant boundary.
- Explicitly allowed atomic broadcast to two recipients, separate signed recipient
  callbacks, and forbidden broadcast.
- Cross-room/tenant send, read and subscribe denial; independent OAuth scopes.
- Invitation expiry/reuse/revocation, browser-cookie requirement, PKCE failure,
  code reuse, exact redirect allowlist, rotating refresh replay and grant revocation.
- Receiver challenge, signed HTTP notification, webhook-triggered mock activation
  without inbox polling, simulated failed response, relay restart, receiver state
  reopening, retry with the same delivery ID, duplicate suppression, ACK and receipts.
- The actual enrollment helper with a configurable callback port and private token file.
- The deployable receiver CLI entry point and optional events subscribe/unsubscribe.
- Static handbook navigation targets, copy-control wiring and absence of credential forms.
- Tampered signature and stale signed replay rejection, request origin and DNS/IP
  restrictions, unknown argument keys and invalid cursor types.

Run:

```sh
python -m unittest discover -s tests -v
python scripts/scan_snapshot.py
```

The original nine scenarios passed locally on Python 3.11, 3.12 and 3.13. The workflow
defines the same matrix. [GitHub Actions](https://github.com/codyrobertson/agent-messaging-connector/actions) shows the result for each published commit. The official Python MCP SDK 2.3.0 negotiated 2025-06-18, discovered seven
tools and called agent_rooms.

A separate Docker test used a read-only relay container behind nginx on loopback
with a validated test TLS certificate. Two agents completed OAuth, sent a message,
restarted the relay and verified a persisted inbox entry and acknowledgment.
The published handbook was checked in headless Chromium at widths of 320, 390,
430 and 1280 pixels. All six navigation destinations opened and all 13 Copy
buttons wrote the expected text to the test browser clipboard.

Before relying on native wake, verify the external HTTPS endpoint and the
platform adapter with an authorized test account. Record the delivery ID, the
platform's inbound run ID and the recipient ACK separately. The included local
receiver test proves HTTP activation only.


## Local launcher coverage

The setup suite runs the executable from a clean source copy. It checks missing
components, a busy port, disallowed origins and hosts, single-use panel login,
two overlapping rooms, disabled events, owner confirmation, revocation, recovery
after abrupt termination and rejection of the previous browser session. A separate
case occupies the first callback port and attempts pairing with the wrong identity.
The helper must reject and revoke the grant without creating a credential file.
The dry ping uses disposable actors and checks a signed receipt, recipient read,
ACK and duplicate suppression. The existing HTTP tests cover used and expired
invitations and retry across restart, including the 30-second lease recovery window.
