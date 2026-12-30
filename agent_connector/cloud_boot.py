"""Railway container entry point. Drop privileges before loading application code."""

import os
from pathlib import Path
import sys


DATA = Path("/data")
SERVICE_ID = 65532


def prepare():
    os.umask(0o077)
    if DATA.is_symlink() or not os.path.ismount(DATA):
        raise SystemExit("Mount a dedicated volume at /data before starting.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(DATA, flags)
    try:
        try:
            os.mkdir("host", 0o700, dir_fd=root)
        except FileExistsError:
            pass
        host = os.open("host", flags, dir_fd=root)
        try:
            info = os.fstat(host)
            if info.st_dev != os.fstat(root).st_dev or info.st_uid not in (0, SERVICE_ID):
                raise SystemExit("Unexpected host directory ownership or filesystem.")
            os.fchmod(host, 0o700)
            os.fchown(host, SERVICE_ID, SERVICE_ID)
        finally:
            os.close(host)
    finally:
        os.close(root)
    os.setgroups([])
    os.setgid(SERVICE_ID)
    os.setuid(SERVICE_ID)
    if (os.getresuid() != (SERVICE_ID,) * 3 or os.getresgid() != (SERVICE_ID,) * 3
            or os.getgroups() or not os.access(DATA / "host", os.R_OK | os.W_OK | os.X_OK)):
        raise SystemExit("Cannot access private storage as the service user.")


def main():
    try:
        prepare()
    except OSError:
        raise SystemExit("Could not prepare /data/host or drop privileges.") from None
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    if os.environ.get("CLANKER_MODE") == "grok-isolated-v1":
        from agent_connector.grok import serve
    else:
        from agent_connector.cloud import serve
    serve(os.environ, DATA)


if __name__ == "__main__":
    main()
