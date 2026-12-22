"""Read a committed Git tree without checking it out or following links."""
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO
import io
import os
import re
import subprocess
import tarfile

from .languages import SOURCE_SUFFIXES


class IndexErrorDetail(ValueError):
    """An input cannot be safely or consistently indexed."""


@dataclass(frozen=True)
class Source:
    path: str
    content: bytes | None
    warning: str | None = None


@dataclass(frozen=True)
class Revision:
    root: Path
    commit: str
    tree: str
    sources: tuple[Source, ...]


def _git(root: Path, limit: int, *args: str) -> bytes:
    env = {
        "PATH": os.defpath, "LC_ALL": "C", "GIT_ALLOW_PROTOCOL": "",
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
    }
    with subprocess.Popen(
        ["git", "-C", str(root), *args], env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as proc:
        assert proc.stdout is not None
        data = proc.stdout.read(limit + 1)
        if len(data) > limit:
            proc.kill()
            raise IndexErrorDetail("Git object or tree exceeds index limits")
        if proc.wait():
            raise IndexErrorDetail(f"Git could not read {args[0]} from the requested repository")
        return data


def read_revision(root: Path, commit: str, *, archive_input=False) -> Revision:
    root = root.resolve(strict=True)
    if not (root / ".git").exists():
        raise IndexErrorDetail("Expected the root of a local Git worktree")
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise IndexErrorDetail("Provide a full lowercase Git commit object ID")
    if _git(root, 32, "cat-file", "-t", commit).strip() != b"commit":
        raise IndexErrorDetail("Object is not a commit")
    if _git(root, 80, "rev-parse", "--verify", commit).decode("ascii").strip() != commit:
        raise IndexErrorDetail("Commit ID must be complete for this repository's object format")
    tree = _git(root, 80, "rev-parse", f"{commit}^{{tree}}").decode("ascii").strip()
    entries = _git(root, 4 << 20, "ls-tree", "-rlz", tree)
    sources: list[Source] = []
    total = 0
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, raw_path = entry.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        if not raw_path.endswith(SOURCE_SUFFIXES) and kind != b"commit":
            continue
        try:
            path = raw_path.decode("utf-8")
        except UnicodeError as exc:
            raise IndexErrorDetail("Non-UTF-8 indexed paths are unsupported") from exc
        if not archive_input and len(sources) >= 2_000:
            raise IndexErrorDetail("More than 2000 indexable paths")
        if mode not in (b"100644", b"100755") or kind != b"blob":
            sources.append(Source(path, None, "link or submodule not indexed"))
            continue
        length = int(size)
        total += length
        if not archive_input and (length > 1 << 20 or total > 32 << 20):
            raise IndexErrorDetail("Indexed source exceeds 1 MiB/file or 32 MiB/snapshot")
        data = _git(root, length, "cat-file", "blob", oid.decode("ascii"))
        if len(data) != length:
            raise IndexErrorDetail("Git blob size mismatch")
        sources.append(Source(path, data))
    return Revision(root, commit, tree, tuple(sources))


def tree_inputs(root: Path, tree: str) -> dict[str, str]:
    """Opaque Git identities for non-indexed runtime inputs and pytest fixture modules."""
    listing = _git(root, 4 << 20, "ls-tree", "-rz", tree)
    result = {}
    for entry in listing.split(b"\0"):
        if entry:
            header, raw_path = entry.split(b"\t", 1)
            path = raw_path.decode("utf-8")
            mode, _, oid = header.decode("ascii").split()
            if (mode not in {"100644", "100755"} or Path(path).name == "conftest.py"
                    or not path.endswith((".py", ".md", ".rst"))):
                result[path] = f"{mode}:{oid}"
    return result


def commit_summary(root: Path, commit: str, expected_tree: str) -> dict:
    """Read immutable object headers, including true parents in shallow checkouts."""
    raw = _git(root, 1 << 20, "cat-file", "commit", commit)
    headers, _, message = raw.partition(b"\n\n")
    if headers.split(b"\n",1)[0] != b"tree " + expected_tree.encode("ascii"):
        raise IndexErrorDetail("Commit tree does not match the stored snapshot")
    parents = [line[7:].decode("ascii") for line in headers.splitlines()
               if re.fullmatch(rb"parent (?:[0-9a-f]{40}|[0-9a-f]{64})",line)]
    return {"parents":parents, "subject":message.decode("utf-8","replace").strip().partition("\n")[0][:1000]}


def write_runner_archive(root: Path, tree: str, destination: BinaryIO) -> None:
    """Export plain committed blobs, without checkout filters, archive attributes or host paths."""
    listing = _git(root, 4 << 20, "ls-tree", "-rlz", tree)
    total = 0
    with tarfile.open(fileobj=destination, mode="w") as archive:
        for index, entry in enumerate(listing.rstrip(b"\0").split(b"\0")):
            if not entry:
                continue
            header, raw_path = entry.split(b"\t", 1)
            mode, kind, oid, size = header.split()
            path = raw_path.decode("utf-8")
            if (mode not in {b"100644", b"100755"} or kind != b"blob"
                    or any(p.lower() in {"", ".", "..", ".git"} for p in path.split("/"))):
                raise IndexErrorDetail("Runner requires a tree of regular files; unsupported path or link")
            length = int(size)
            total += length
            if index >= 4000 or length > 8 << 20 or total > 32 << 20:
                raise IndexErrorDetail("Runner input exceeds 4000 files, 8 MiB/file or 32 MiB/tree")
            content = _git(root, length, "cat-file", "blob", oid.decode("ascii"))
            if len(content) != length:
                raise IndexErrorDetail("Git blob size mismatch")
            info = tarfile.TarInfo(path)
            info.size = length
            info.mode = 0o755 if mode == b"100755" else 0o644
            archive.addfile(info, io.BytesIO(content))
