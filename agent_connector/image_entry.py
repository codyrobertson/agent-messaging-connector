#!/usr/local/bin/python -I
"""Single-image entry point. No external setup tools or account credentials."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, "/app")
from agent_connector import cloud_boot, image_ops

HELP = """ClankerNet · private MCP relay
Run the offline check without a domain, volume or accounts:
  docker run --rm --network none IMAGE check

To host, replace IMAGE with the image name and relay.example.org with your
own DNS name. Hosting needs outbound HTTPS to ChatGPT client metadata.
Point an HTTPS reverse proxy at 127.0.0.1:8080. Use a new volume.
  docker run -d --name clankernet --restart unless-stopped -v clankernet-data:/data -p 127.0.0.1:8080:8080 -e CLANKER_DOMAIN=relay.example.org IMAGE
  docker exec clankernet clankernet status
  docker exec clankernet clankernet room
  docker exec clankernet clankernet export host
  docker exec clankernet clankernet export party

Optional local dashboard on Mac or Linux with Python 3.11+ and Docker.
In a fresh directory, copy the launcher from your trusted container:
  docker cp clankernet:/app/dashboard.pyz .
  python3 -I dashboard.pyz --domain relay.example.org

Wait for healthy status first. Export prints a private file copy command.
Share only the party file with the verified guest. Keys expire in ten minutes.
Use the /join page and authorize separately. Never paste keys into an agent.
For optional notifications add -e CLANKER_EVENTS=on before first startup.
To see all operator actions run docker exec clankernet clankernet help.
"""


def main():
    args = sys.argv[1:]
    if args in (["help"], ["-h"], ["--help"]):
        print(HELP)
        return image_ops.main(["help"])
    if args == ["check"]:
        if os.getuid() == 0:
            os.setgroups([])
            os.setgid(65532)
            os.setuid(65532)
        from agent_connector.image_check import check
        print(json.dumps(check(), sort_keys=True))
        return 0
    if args and args != ["serve"]:
        return image_ops.main(args)
    if not os.environ.get("CLANKER_DOMAIN"):
        print(HELP)
        return 2
    if not os.path.ismount("/data"):
        raise SystemExit("Mount a dedicated volume with -v clankernet-data:/data.")
    cloud_boot.prepare()
    from agent_connector.cloud_config import _public_domain
    try:
        _public_domain(os.environ["CLANKER_DOMAIN"])
    except Exception:
        raise SystemExit("CLANKER_DOMAIN must be a bare public DNS name without https scheme, path or port.") from None
    from agent_connector.cloud import serve
    from agent_connector.host import CHATGPT_CLIENT
    from agent_connector import cimd
    redirect = os.environ.get("CLANKER_REDIRECT")
    if not redirect:
        try:
            redirects = cimd.startup_fetch(CHATGPT_CLIENT)["redirect_uris"]
        except Exception:
            raise SystemExit("Cannot read ChatGPT OAuth metadata. Hosting needs working DNS and outbound HTTPS. For offline proof run check.") from None
        if not isinstance(redirects, list) or len(redirects) != 1:
            raise SystemExit("Set CLANKER_REDIRECT to the verified ChatGPT redirect.")
        redirect = redirects[0]
    serve(dict(RAILWAY_PUBLIC_DOMAIN=os.environ["CLANKER_DOMAIN"],
               RAILWAY_VOLUME_MOUNT_PATH="/data", PORT="8080",
               CLANKER_REDIRECT=redirect, CLANKER_EVENTS=os.environ.get("CLANKER_EVENTS", "off")),
          Path("/data"))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit("Check the mounted /data volume, stored settings, domain and ChatGPT metadata connectivity.")
