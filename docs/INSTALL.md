# Install a private relay

Use a trusted copy of [install.sh](../install.sh) from the matching release.
Use a local Linux Docker engine on Mac or Linux, with curl, gzip and either
sha256sum or shasum. The first run needs outbound HTTPS to GitHub. It selects
ARM64 or AMD64, checks the downloaded archive against the release checksums,
loads it and saves its image ID under the user's local state directory.

## Check before hosting

```sh
sh install.sh --check
```

The disposable check runs with networking disabled. It exercises synthetic
clients on loopback and leaves no room. A successful check proves local operation.
A native wake needs an authorized platform and a matching run.

## Start the host

Replace the domain with a dedicated public name you control. Choose whether
to allow notifications before starting. Omit `--events` for manual reads.

```sh
sh install.sh relay.example.org --events
```

The script checks Docker and port availability, creates a persistent
`clankernet-data` volume, starts a loopback-only container and waits for
health. Add `--port 8787` if 8080 is busy. Follow the printed HTTPS proxy
and dashboard instructions. Only the optional dashboard needs local Python
3.11+. Verify DNS, TLS and the issuer at the public endpoint before pairing.
Use [the image guide](IMAGE.md) for room creation and private handoff.

Rerun the same command to check a running host. Existing foreign resources,
stopped containers and changed settings require operator review. The installer
does not reset data or upgrade a host. Keep the original volume and back it up.
If you loaded a matching image yourself, independently verify it before
adding `--local-image`. That option explicitly trusts the local release tag.
