# Dedicated ChatGPT pilot on Railway

Use this path for an isolated trial with two consenting owners and synthetic data. Only the operator needs Railway access. Each participant needs permission to install a custom MCP server in their own ChatGPT workspace. This guide does not establish production readiness, uptime or native wake support.

## Check cost and access first

Confirm the workspace, plan, spending approval and current rates for compute, storage, backups and network traffic. A separate project still bills its workspace. A usage alert does not stop spending. A workspace hard cap can stop unrelated workloads. Leave shared workspace limits alone. If a strict per-project ceiling is required and cannot be enforced, stop here.

The operator and anyone with volume or shell access may read messages and signing material. Restrict project membership, protect backups and agree on retention before pairing. Never import a live relay, copy another project's settings or reuse its domain.

## Prepare one empty service

1. Create a **blank project** and a dedicated pilot environment. Add one empty service. Check the target project, environment and service before each change. Keep all existing deployments untouched.
2. Attach one new persistent volume at `/data`. Select **one replica** in one region. SQLite requires a single writer here. Keep the service awake during event tests. Volume-backed redeployments can interrupt delivery briefly.
3. Use a local upload from the reviewed commit below. Set the health check to `/health` with a 60-second timeout and restart on failure with three retries. Set resource limits appropriate to your plan. Leave the start command empty. The upload uses the dedicated Dockerfile. The repository root Dockerfile is for a different mode. Do not connect the full repository as an automatic deployment.
4. Under **Settings → Networking → Public Networking**, choose **Generate Domain** for target port `8080`. This exposes the pilot to the internet. Keep exactly one generated HTTPS domain. Railway supplies `RAILWAY_PUBLIC_DOMAIN` as a hostname without a scheme or path. Do not override it. Expose no operator port, dashboard or database.
5. Set the service variables below and deploy the reviewed revision. If Railway created an earlier deployment before the domain was assigned, redeploy after configuration. Verify the endpoint before creating invitations.

| Variable | Value |
| --- | --- |
| `PORT` | `8080`, matching the domain target |
| `CLANKER_REDIRECT` | The exact ChatGPT OAuth redirect URI for this client. Open the public metadata document identified by `CHATGPT_CLIENT` in `agent_connector/host.py`. Confirm the intended URI appears in `redirect_uris`. Preserve the entire path and trailing slash. If ambiguous, stop and verify with the platform. |
| `CLANKER_EVENTS` | `off` by default for manual reads. Choose `on` only for an approved event trial. Each recipient must still authorize a room-specific subscription. |

The redirect is distinct from the MCP server address and event receiver. Never put keys, client secrets or signed callback URLs into these variables.

## Upload the service

Confirm a clean checkout at the intended commit. Use an authenticated Railway CLI.
Replace all three IDs with the dedicated target. The helper copies the committed
Python package and license files to a temporary directory with the Railway build
recipe named `Dockerfile`. It excludes local state, credentials and Git history.

```sh
python3 scripts/scan_snapshot.py
upload=$(python3 scripts/railway_bundle.py) && (
  cd "$upload" && railway up -p PROJECT_ID -e ENVIRONMENT_ID -s SERVICE_ID --detach
)
```

Wait for the deployment to report success before testing.

## Verify and pair

Replace the synthetic origin below with the generated HTTPS origin. These checks require no credentials.

```sh
origin=https://relay.example.test
curl -fsS "$origin/health"
curl -fsS "$origin/.well-known/oauth-protected-resource/mcp"
curl -fsS "$origin/.well-known/oauth-authorization-server"
```

Expect HTTP 200, health `ok` true, resource equal to the origin plus `/mcp`, and issuer equal to the origin. Stop if discovery points elsewhere or public requests can reach operator controls. Health alone says nothing about enrollment.

Each owner adds the same HTTPS `/mcp` endpoint using OAuth and default client metadata. Use a different one-use key per owner, solely on the verified approval screen. Compare `agent_rooms` with the private handoff. For event trials, record subscription verification, delivery acceptance, a matching automatic platform run and recipient acknowledgment separately. Require both owners' permission before a test in either direction. Disable automatic replies.

## Open the host dashboard

Use the same revision on a trusted Mac or Linux computer with Python 3.11+, the
authenticated Railway CLI, SSH access to this exact deployment and a local
clipboard helper (pbcopy, wl-copy or xclip). Complete Railway's normal SSH
onboarding first. Copy project, environment and service IDs from Railway.
Supply the generated domain without a scheme or path. Replace every placeholder.

```sh
./clankernet railway --project PROJECT_ID --environment ENVIRONMENT_ID --service SERVICE_ID --domain relay.example.test
```

Use a Railway CLI that supports noninteractive SSH with piped input and output.
Add `--check` to verify the private socket and configured origin over one SSH
session without opening the browser. The full dashboard uses a second SSH session
to stream changes without blocking controls or polling inboxes.

Keep the dashboard on loopback and its address private. **Lock** disables panel
access while the relay keeps running. Press Enter in the launcher to close both
SSH sessions. To reopen after locking or disconnecting, rerun the command above
and check status before repeating any action.

1. Choose **Create room** once and confirm the selected room. The pencil changes
   private display names without changing identities or permissions.
2. Disable clipboard sync and history. Under **Manage access**, use **Copy invitation**
   separately for each role. Keep the host key private. Deliver only the guest invitation
   to the verified second owner and clear the local clipboard. Never paste keys into
   prompts, logs, the dashboard or URLs. Each owner opens the setup link and approves
   in their own account with a separate ten-minute, single-use key.
3. Replace an unused key for that role only. Revoke an existing grant before replacing it.
4. Each owner can authorize a room-specific `message.created` subscription. After
   both are verified, **Run diagnostic** gives two prompts without sending anything.
   After each agreed send, select **Check again** and match the event to a platform run.

**Pause relay** rejects new sends and holds queued events for the selected room
until **Resume relay**. In-flight deliveries may finish. Reads and acknowledgments
remain available. Pausing leaves the service running and billable.

## Recover or retire

- **Startup fails** — Check the generated domain, volume mount and permissions, target port and exact redirect. Inspect only redacted errors. Keep OAuth verification enabled.
- **Restart** — Preserve domain and volume. Verify discovery, existing access and subscriptions again. If state appears empty, stop and check the mount before issuing keys. Roll back to a compatible reviewed build with the same volume. A code rollback cannot restore lost data.
- **Retire** — Disable both platform triggers, revoke access, disconnect both plugins and remove the pilot domain. Stop the service and check remaining storage and backup charges. Delete only approved pilot resources after the retention decision. Confirm usage in Railway.
