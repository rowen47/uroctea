#!/usr/bin/env python3
"""Create the allowlisted Uroctea source export from a local Git commit."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
VERSION = "v0.6.2-experimental"
VALIDATED = "fe79b58d43225ae23ed86eedeec3448a264dacbd"


def git(*arguments):
    return subprocess.check_output(["git", *arguments], cwd=ROOT)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="existing local output directory")
    args = parser.parse_args()
    commit = git("rev-parse", "HEAD").decode().strip()
    component = f"uroctea-{VERSION}"
    name = component + ".tar.gz"
    archive = args.output / name
    sidecar = archive.with_suffix(".gz.sha256")
    if any(path.exists() or path.is_symlink() for path in (archive, sidecar)):
        parser.error("archive or checksum already exists")
    paths = [line for line in git("show", f"{commit}:PUBLICATION_MANIFEST.txt").decode().splitlines()
             if line and not line.startswith("#")]
    if not paths or any(not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", item) or
                        any(part in {".", "..", ".git"} for part in item.split("/")) for item in paths):
        parser.error("invalid path in publication allowlist")
    listing = git("ls-tree", "-r", "-z", commit, "--", *paths)
    for record in listing.rstrip(b"\0").split(b"\0"):
        mode, _, _ = record.split(b" ", 2)
        if mode not in {b"100644", b"100755"}:
            parser.error("release source export only accepts regular tracked files")
    provenance = {"VERSION": VERSION, "SOURCE_COMMIT": commit, "VALIDATED_SOURCE_COMMIT": VALIDATED}
    with tempfile.TemporaryDirectory(dir=args.output, prefix=".uroctea-release-") as work:
        temp = Path(work) / name
        with temp.open("xb") as output:
            process = subprocess.Popen(["git", "archive", "--format=tar", f"--prefix={component}/",
                *(f"--add-virtual-file={component}/{key}:{value}\n" for key, value in provenance.items()),
                commit, "--", *paths], cwd=ROOT, stdout=subprocess.PIPE)
            with process.stdout:
                compressed = subprocess.run(["gzip", "-n"], stdin=process.stdout, stdout=output, check=False)
            if process.wait() or compressed.returncode:
                parser.error("source export failed")
        checksum = hashlib.sha256(temp.read_bytes()).hexdigest()
        archive.hardlink_to(temp)
        with sidecar.open("x") as stream:
            stream.write(f"{checksum}  {name}\n")
    print(f"{checksum}  {archive}")


if __name__ == "__main__":
    main()
