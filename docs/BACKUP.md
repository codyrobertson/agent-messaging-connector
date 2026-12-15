# Recover a private host

Use this for a two-owner host directory (`runtime/host` locally or `/data/host`
in the dedicated image). It saves every room, membership, label, relay policy,
message, receipt and idempotency record together. A live SQLite backup includes
committed WAL transactions. Configuration changes during capture cause a failure.
Schedule room changes outside the backup window.

Recovery requires fresh invitations and authorization. The backup copy drops
tokens, pending sign-ins and invitation material, revokes all grants, removes
callback URLs and signing keys, expires subscriptions and marks queued deliveries
failed. Recovery will not replay old notifications. The original host stays online
and retains its access. A provider volume snapshot taken separately can contain
usable credentials and requires separate protection.

## Create an encrypted backup

Use Python 3.11+ with the matching connector package and `age` 1.1 or newer
(`brew install age` or `apt-get install age`). Use encrypted local storage for
the live volume, private work directories and the offline recovery machine.
Allow room for a temporary SQLite copy and vacuum. Restrict the host directory
to its service user with mode 0700. Use that same user for capture.

On the **offline recovery machine**, outside any checkout, create the recovery
identity once. Keep a second protected copy in a separate location.

```sh
umask 077
age-keygen -o recovery.agekey
age-keygen -y recovery.agekey > recipient.pub
```

Transfer **only** `recipient.pub` to the host. Verify its contents through a
trusted channel. From the source checkout on the host, with the public file
in the home directory, run

```sh
umask 077
mkdir -p "$HOME/relay-backups"
python3 -m agent_connector.backup create runtime/host \
  "$HOME/relay-backups/$(date -u +%Y%m%dT%H%M%SZ).age" \
  --recipient "$(cat "$HOME/recipient.pub")"
```

For a running Docker host with `age` installed in the image, use a unique
temporary name and copy only ciphertext off the service.

```sh
(
  set -eu
  umask 077
  name="relay-$(date -u +%Y%m%dT%H%M%SZ).age"
  mkdir -p "$HOME/relay-backups"
  docker exec --user 65532:65532 --workdir /app clankernet \
    python -m agent_connector.backup create /data/host "/tmp/$name" \
    --recipient "$(cat "$HOME/recipient.pub")"
  docker cp "clankernet:/tmp/$name" "$HOME/relay-backups/$name"
  docker exec --user 65532:65532 clankernet rm "/tmp/$name"
)
```

Record the printed SHA-256 digest, capture time and build in a separate trusted
log. Anyone with the public recipient can encrypt an arbitrary file. Never trust
a replacement digest supplied alongside an untrusted archive. Store the archive
off-host and verify the copy against your log. Schedule captures at the required
recovery interval, alert on failure or stale copies, and expire old copies under
your retention policy. These commands do not install a scheduler. A killed
process may leave a private temporary snapshot. Inspect and remove only known
staging directories after confirming the operation has ended.

## Rehearse restoration

Use a new, absent destination under a private directory on the offline machine.
Use the trusted digest from the log. The recovery identity must be a private
file (0600) and must stay offline.

```sh
python3 -m agent_connector.backup restore relay.age ./recovered-host \
  --identity ./recovery.agekey --sha256 "$TRUSTED_SHA256"
```

Check the recovered room count, last committed sequence, original domain and
policy. Reconcile any erasure or revocation decisions since capture. Restore
only after stopping the failed instance. Use the same build and environment
settings. Move the recovered directory into the host location on an empty
volume, preserving mode 0700 and files 0600 with service ownership (UID/GID
65532 for Docker). Keep the identity outside the service. Start one instance,
verify health and room membership, then have each owner pair again. Reconcile
missed messages manually before enabling a new notification subscription.
