"""Write or check provenance.sha256 for a mod folder, in the format `sha256sum --check` reads."""

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path

MANIFEST = "provenance.sha256"


def fail(message: str) -> None:
    print(f"::error::{message}")
    sys.exit(1)


def sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def outputs(bundle_name: str) -> set[str]:
    """Files the action writes into the mod folder, which the manifest never covers."""
    return {MANIFEST, "provenance.json", bundle_name}


def list_files(mod_dir: Path) -> list[str]:
    return sorted(p.relative_to(mod_dir).as_posix() for p in mod_dir.rglob("*") if p.is_file())


# sha256sum escapes backslash and newline in names and marks each escaped line with a leading backslash.
# coreutils 9 also escapes carriage return, which coreutils 8 cannot read, so it is written raw.
def format_line(digest: str, rel: str) -> str:
    escaped = rel.replace("\\", "\\\\").replace("\n", "\\n")
    prefix = "\\" if escaped != rel else ""
    return f"{prefix}{digest}  {escaped}\n"


def parse_line(line: str) -> tuple[str, str] | None:
    escaped = line.startswith("\\")
    digest, separator, rel = line.removeprefix("\\").partition("  ")
    if not separator or len(digest) != 64:
        return None
    if escaped:
        rel = re.sub(r"\\([\\nr])", lambda m: {"\\": "\\", "n": "\n", "r": "\r"}[m[1]], rel)
    return digest, rel


def write(mod_dir: Path, bundle_name: str) -> None:
    if not mod_dir.is_dir():
        fail(f"'{mod_dir}' is not a directory")

    # Exclude old outputs from the new manifest
    for name in outputs(bundle_name):
        (mod_dir / name).unlink(missing_ok=True)

    files = list_files(mod_dir)
    if not files:
        fail(f"no files found in {mod_dir}")

    manifest = "".join(format_line(sha256(mod_dir / rel), rel) for rel in files)
    (mod_dir / MANIFEST).write_text(manifest, encoding="utf-8", newline="\n")

    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"count={len(files)}\n")
    print(f"Manifest covers {len(files)} files:")
    print(manifest, end="")


def check(mod_dir: Path, complete: bool, bundle_name: str) -> None:
    # str.splitlines() also breaks on characters such as U+2028 that are legal in file names.
    # Decoding bytes keeps carriage returns that read_text() would turn into newlines.
    text = (mod_dir / MANIFEST).read_bytes().decode("utf-8")
    lines = text.removesuffix("\n").split("\n")
    listed = set()
    mismatched = []
    for number, line in enumerate(lines, 1):
        parsed = parse_line(line)
        if parsed is None:
            fail(f"{MANIFEST} line {number} is malformed: {line!r}")
        expected, rel = parsed
        listed.add(rel)
        path = mod_dir / rel
        if not path.is_file() or sha256(path) != expected:
            mismatched.append(rel)

    unlisted = []
    if complete:
        unlisted = [rel for rel in list_files(mod_dir) if rel not in listed | outputs(bundle_name)]

    if mismatched:
        print(f"::error::{len(mismatched)} files missing or changed: {', '.join(mismatched)}")
    if unlisted:
        print(f"::error::{len(unlisted)} files not in {MANIFEST}: {', '.join(unlisted)}")
    if mismatched or unlisted:
        sys.exit(1)
    scope = " and no other files are present" if complete else ""
    print(f"All {len(lines)} files match {MANIFEST}{scope}")


if __name__ == "__main__":
    # Use utf-8 for stdout consistently. 
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    write_cmd = commands.add_parser("write", help="hash every file and write the manifest")
    write_cmd.add_argument("mod_dir", type=Path)
    write_cmd.add_argument("bundle_name")
    check_cmd = commands.add_parser("check", help="verify every file against the manifest")
    check_cmd.add_argument("mod_dir", type=Path)
    check_cmd.add_argument(
        "--complete",
        action="store_true",
        help="also fail on files in the folder that the manifest does not list",
    )
    check_cmd.add_argument(
        "--bundle-name",
        default="provenance.sigstore.json",
        help="bundle file that --complete accepts alongside the manifest (default: %(default)s)",
    )
    args = parser.parse_args()

    if args.command == "write":
        write(args.mod_dir, args.bundle_name)
    else:
        check(args.mod_dir, args.complete, args.bundle_name)
