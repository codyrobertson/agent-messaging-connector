"""Create a dedicated upload directory from reviewed Git objects only."""
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def bundle():
    commit = git("rev-parse", "HEAD").decode().strip()
    files = git("ls-tree", "-r", "--name-only", commit, "agent_connector").decode().splitlines()
    output = Path(tempfile.mkdtemp(prefix="relay-upload-"))
    for path in ["LICENSE", "NOTICE.md", "Dockerfile.railway", *files]:
        if path.startswith("agent_connector/") and Path(path).suffix != ".py":
            continue
        target = output / ("Dockerfile" if path == "Dockerfile.railway" else path)
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(git("show", commit + ":" + path))
    return output


if __name__ == "__main__":
    print(bundle())
