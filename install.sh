#!/bin/sh
# Run from a trusted release on a local Docker host.
set -eu
umask 077
export LC_ALL=C
version=1.0.0-rc.1
image=clankernet:$version
release=https://github.com/codyrobertson/agent-messaging-connector/releases/download/v$version
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage='Usage: sh install.sh --check | sh install.sh relay.example.org [--events] [--port 8080]'
domain=
events=off
port=8080
check=no
local_image=no
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help) echo "$usage"; exit 0 ;;
        --local-image) local_image=yes ;;
        --check) check=yes ;;
        --events) events=on ;;
        --port) shift; port=${1:-} ;;
        -*|'') fail "$usage" ;;
        *) [ -z "$domain" ] || fail "$usage"; domain=$1 ;;
    esac
    shift
done
case "$port" in ''|0*|*[!0-9]*|??????*) fail "$usage";; esac
[ "$port" -le 65535 ] || fail "$usage"
if [ "$check" = yes ]; then
    [ -z "$domain" ] && [ "$events" = off ] || fail "$usage"
else
    case "$domain" in ''|*[!a-z0-9.-]*|*.local|*.invalid|*.internal|*.test|*.example|*.localhost|*.onion|*.arpa) fail "$usage";; esac
    [ "${#domain}" -le 253 ] && printf '%s\n' "$domain" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' || fail "$usage"
fi
command -v docker >/dev/null || fail "Install Docker and start its local Linux engine."
endpoint=${DOCKER_HOST:-}
if [ -z "$endpoint" ] || [ -n "${DOCKER_CONTEXT:-}" ]; then
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}') || fail "Check Docker context."
fi
case "$endpoint" in unix:///*) ;; *) fail "Select a local Unix-socket Docker context." ;; esac
engine=$(docker info --format '{{.Architecture}} {{.OSType}}' 2>/dev/null) || fail "Start Docker and check access."
case "$engine" in
    'aarch64 linux'|'arm64 linux') arch=arm64 ;;
    'x86_64 linux'|'amd64 linux') arch=amd64 ;;
    *) fail "Use a Linux Docker engine on ARM64 or AMD64." ;;
esac

label=org.clankernet.install
profile="$version/$domain/$port/$events"
existing=no
if [ "$check" = no ]; then
    names=$(docker ps -a --format '{{.Names}}')
    volumes=$(docker volume ls --format '{{.Name}}')
    if printf '%s\n' "$names" | grep -qx clankernet; then
        saved=$(docker inspect --type container --format '{{index .Config.Labels "org.clankernet.install"}} {{.State.Running}}' clankernet)
        [ "$saved" = "$profile true" ] || fail "Different or stopped clankernet container. Review it before restart or upgrade. Nothing replaced."
        existing=yes
    elif printf '%s\n' "$volumes" | grep -qx clankernet-data; then
        fail "Existing clankernet-data volume. Use the recovery guide. Nothing replaced."
    fi
fi

if [ "$existing" = no ]; then
    id=
    cache=${XDG_STATE_HOME:-"$HOME/.local/state"}/clankernet
    receipt=$cache/$version-$arch.id
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        [ "$local_image" = no ] || fail "Preloaded image $image is missing."
        mkdir -p "$cache"
        tmp=$(mktemp -d "${TMPDIR:-/tmp}/clankernet.XXXXXXXX")
        trap 'rm -rf "$tmp"' EXIT
        trap 'exit 1' HUP INT TERM
        (
            cd "$tmp"
            file=clankernet-$arch.tar.gz
            for asset in SHA256SUMS "$file"; do
                curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 "$release/$asset" -o "$asset"
            done
            awk -v file="$file" 'length($1)==64 && $1 ~ /^[a-fA-F0-9]+$/ && $2==file && NF==2 {print $1 "  " file; n++} END {exit n!=1}' SHA256SUMS > selected.sha256 || fail "Missing or ambiguous image checksum."
            if command -v sha256sum >/dev/null; then sha256sum -c selected.sha256 >&2
            else shasum -a 256 -c selected.sha256 >&2; fi
            gzip -dc "$file" > image.tar
            docker load -i image.tar >&2
        )
    else
        id=$(docker image inspect "$image" --format '{{.Id}}')
        if [ "$local_image" = no ]; then
            [ -f "$receipt" ] && [ "$(cat "$receipt")" = "$id" ] ||
                fail "Unrecognized local $image. Verify it independently before using --local-image."
        fi
        echo "Using local Docker image $image." >&2
    fi
    if [ -z "${id:-}" ]; then
        id=$(docker image inspect "$image" --format '{{.Id}}')
        new=$(mktemp "$cache/receipt.XXXXXXXX")
        echo "$id" > "$new"
        mv -f "$new" "$receipt"
    fi
    if [ "$check" = yes ]; then
        docker run --rm --network none "$id" check
        exit 0
    fi
    bind="127.0.0.1:$port:8080"
    docker run --rm -p "$bind" --entrypoint python "$id" -I -c 'pass' >/dev/null ||
        fail "Could not bind loopback. Check Docker or retry with --port 8787."
    docker run -d --name clankernet --restart unless-stopped --label "$label=$profile" \
        -v clankernet-data:/data -p "$bind" -e "CLANKER_DOMAIN=$domain" \
        -e "CLANKER_EVENTS=$events" "$id" >/dev/null
fi

attempt=0
until [ "$(docker inspect --type container --format '{{.State.Health.Status}}' clankernet)" = healthy ]; do
    attempt=$((attempt+1))
    [ "$attempt" -lt 45 ] || fail "Relay did not become healthy. Check docker logs clankernet and keep the volume."
    sleep 1
done
cat <<EOF
Local relay healthy. Route HTTPS for $domain to http://127.0.0.1:$port
Verify https://$domain/health before inviting anyone.
MCP: https://$domain/mcp (OAuth)
Join: https://$domain/join
Events: $events
Check rooms: docker exec clankernet clankernet status
Create one new pair: docker exec clankernet clankernet room
Open the private dashboard in a fresh directory with Python 3.11+:
docker cp clankernet:/app/dashboard.pyz . && python3 -I dashboard.pyz --domain $domain
EOF
