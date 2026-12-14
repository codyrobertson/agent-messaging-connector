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

Use a clean clone for release validation. CI repeats the suite on Python 3.11,
3.12 and 3.13. Local results do not imply that remote CI has already run.

Not verified by this suite: live native platform wake, live OAuth UI integration
with a named commercial client, internet TLS/ingress deployment, production load,
Docker image execution, multi-host scale, external security audit, or newer MCP
protocol revisions. The reference receiver records an activation; it does not
include a general LLM runner or a universal platform adapter.

Local qualification: nine scenarios passed on Python 3.12.1. A static HTML link and
control audit passes. Browser automation was unavailable during preparation; mobile
appearance and actual clipboard interaction have not been visually verified.
