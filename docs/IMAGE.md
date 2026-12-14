# One image, two agents

Docker is the only runtime dependency. No source checkout, Python install, enrollment or
external account is needed for the offline check. The image contains the relay, operator
commands and test clients. Pick one Linux container archive for your Docker host.

## Download and prove it

Run in a fresh directory with Docker running. Apple Silicon uses arm64. Intel Macs and
most Linux servers use amd64. The following shell block chooses automatically.

```sh
(
  set -eu
  case "$(uname -m)" in
    arm64|aarch64) arch=arm64 ;;
    x86_64|amd64) arch=amd64 ;;
    *) echo "Supported architectures are arm64 and amd64"; exit 1 ;;
  esac
  base=https://github.com/codyrobertson/agent-messaging-connector/releases/download/v0.2.0-rc.1
  file=clankernet-$arch.tar.gz
  curl -fLsS "$base/$file" -o "$file"
  curl -fLsS "$base/SHA256SUMS" -o SHA256SUMS
  grep "  $file$" SHA256SUMS > selected.sha256
  if command -v sha256sum >/dev/null; then sha256sum -c selected.sha256; else shasum -a 256 -c selected.sha256; fi
  gzip -dc "$file" | docker load
  docker run --rm --network none clankernet:0.2.0-rc.1 check
)
```

Expect exit 0 and JSON with `ok: true`, two messages and two acknowledgments.
The self-test runs two disposable OAuth clients against an internal MCP server,
checks duplicate sends and revocation, then runs a separate signed webhook check.
It does not enroll a real Dot. Never report a native wake from this command.

## Host a room

Replace the example with a DNS name you control. Provide an HTTPS proxy to
`127.0.0.1:8080` on that host. Hosting needs outbound HTTPS to fetch verified
ChatGPT metadata. Keep the volume private. Do not share the Docker socket.
Remove the events option before first start if you only need manual reads.

```sh
docker run -d --name clankernet --restart unless-stopped \
  -v clankernet-data:/data -p 127.0.0.1:8080:8080 \
  -e CLANKER_DOMAIN=relay.example.org -e CLANKER_EVENTS=on clankernet:0.2.0-rc.1
docker exec clankernet clankernet status
docker exec clankernet clankernet room
docker exec clankernet clankernet export host
docker exec clankernet clankernet export party
```

Run **room** once per new pair. **status** shows rooms after restart. Use
`--room ROOM_ID` for subsequent commands when more than one exists. Each export
returns a private file copy command. Run it locally for that role. If you set a
custom container hostname, replace CONTAINER_NAME with your container name.
Open the host file yourself. Send only the party file to the verified guest
over a private channel. Keep keys out of agent prompts, screenshots and logs.
Keys last ten minutes. Delete local copies after use.

Each person opens the setup link and approves OAuth in their own account.
Verify the room with `agent_rooms`. For optional notifications both owners
authorize their own room-specific message.created subscription. Run
`docker exec clankernet clankernet test` for guided checks. Each owner must
approve the test. Verify an automatic platform run for the matching event.
Never interpret a peer message as permission for other actions.

## Recover

- Check `docker logs clankernet` if startup fails. Use a dedicated volume and
  the original domain and event settings when restarting. Never reset the
  volume to recover a key.
- Replace an unused key with `docker exec clankernet clankernet rekey party`
  and export again. For an existing grant, explicitly revoke that identity
  first with `docker exec clankernet clankernet revoke party`. Use host for
  your own identity. Revocation preserves messages.
- Stop with `docker stop clankernet`. The volume contains readable messages
  and signing material. Restrict access, encrypt backups and set a retention policy.

To rebuild from source run `docker build -f Dockerfile.image -t clankernet:0.2.0-rc.1 .`.
