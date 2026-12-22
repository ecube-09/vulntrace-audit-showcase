"""Bounded ZIP intake. Build Git objects without extracting repository paths."""
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import re
import stat
import subprocess
import unicodedata
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from sqlalchemy import Engine, text

from .languages import language
from .store import import_commit


def members(raw: bytes) -> list[tuple[str, bytes, bytes]]:
    files = []
    entries, paths = set(), {}
    total = indexed_files = 0
    try:
        with ZipFile(BytesIO(raw)) as archive:
            if len(archive.infolist()) > 4000:
                raise ValueError("ZIP exceeds 4000 entries")
            for item in archive.infolist():
                name = item.orig_filename.removesuffix("/")
                parts = name.split("/")
                if (len(name.encode()) > 1024 or any(ord(ch) < 32 or ch in "\\:" for ch in name)
                        or any(p.casefold() in {"", ".", "..", ".git"} for p in parts)):
                    raise ValueError("Unsafe ZIP path")
                mode = item.external_attr >> 16
                directory = item.is_dir()
                if (stat.S_IFMT(mode) not in {0, stat.S_IFDIR if directory else stat.S_IFREG}
                        or item.flag_bits & 1 or item.compress_type not in {ZIP_STORED, ZIP_DEFLATED}):
                    raise ValueError("Unsupported ZIP member type or compression")
                for i in range(1, len(parts) + 1):
                    prefix = "/".join(parts[:i])
                    key = unicodedata.normalize("NFC", prefix).casefold()
                    identity = (prefix, i < len(parts) or directory)
                    if paths.setdefault(key, identity) != identity:
                        raise ValueError("Colliding ZIP paths")
                if name in entries:
                    raise ValueError("Duplicate ZIP entry")
                entries.add(name)
                total += item.file_size
                if item.file_size > 8 << 20 or total > 32 << 20:
                    raise ValueError("ZIP exceeds 8 MiB/member or 32 MiB expanded")
                if not directory:
                    if language(name):
                        indexed_files += 1
                        if indexed_files > 2000 or item.file_size > 1 << 20:
                            raise ValueError("Source index limit: 2000 files, 1 MiB/file")
                    with archive.open(item) as stream:
                        content = stream.read(item.file_size + 1)
                    if len(content) != item.file_size:
                        raise ValueError("ZIP size mismatch")
                    files.append((name, b"100755" if mode & 0o111 else b"100644", content))
        if not files:
            raise ValueError("ZIP contains no regular files")
    except (BadZipFile, EOFError, RuntimeError, zlib.error) as exc:
        raise ValueError("Invalid ZIP archive") from exc
    return sorted(files)


def import_zip(db: Engine, path: Path, collection: str) -> dict:
    with path.open("rb") as stream:
        raw = stream.read((16 << 20) + 1)
    return import_bytes(db, raw, collection)


def import_bytes(db: Engine, raw: bytes, collection: str) -> dict:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", collection):
        raise ValueError("Collection must be a short alphanumeric name (hyphens and underscores allowed)")
    collection = collection.lower()
    if len(raw) > 16 << 20:
        raise ValueError("ZIP exceeds 16 MiB compressed")
    files = members(raw)
    digest = sha256(raw).hexdigest()
    store = Path(os.environ.get("VULNTRACE_ARCHIVE_DIR", "~/.local/share/vulntrace/archives")).expanduser().resolve()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = store / collection
    ref = "refs/vulntrace/zip/" + digest
    env = {"PATH": os.defpath, "LC_ALL": "C", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args: str, data: bytes = b"") -> bytes:
        proc = subprocess.run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args],
                              input=data, capture_output=True, env=env, timeout=60)
        if proc.returncode:
            raise ValueError("Could not store ZIP as Git objects")
        return proc.stdout.strip()

    with (store / (collection + ".lock")).open("ab") as lock:
        # Closing the handle releases the collection lock on both platforms.
        if os.name == "nt":
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX)
        marker = root / ".vulntrace-archive"
        if not root.exists():
            root.mkdir(mode=0o700)
            marker.touch()
        if root.is_symlink() or not marker.is_file():
            raise ValueError("Collection directory is not a managed archive repository")
        git("init", "-q", "--template=")
        # Fresh import branch per archive. Fixed author/time/message give identical file
        # trees identical synthetic commits, regardless of ZIP order or modification time.
        if not git("for-each-ref", "--format=%(objectname)", ref):
            commands = BytesIO()
            commands.write(f"commit {ref}\ncommitter VulnTrace <archive@localhost> 1 +0000\n".encode())
            commands.write(b"data 11\nZIP capture\ndeleteall\n")
            for name, mode, content in files:
                quoted = "".join(f"\\{v:03o}" for v in name.encode()).encode()
                commands.write(b'M ' + mode + b' inline "' + quoted + b'"\n')
                commands.write(f"data {len(content)}\n".encode())
                commands.write(content)
                commands.write(b"\n")
            commands.write(b"\ndone\n")
            git("fast-import", "--quiet", "--done", data=commands.getvalue())
        commit = git("rev-parse", ref).decode()
    # Archive provenance and the index are published in the same transaction.
    with db.begin() as c:
        sid = import_commit(c, root, commit)
        c.execute(text("""INSERT INTO archive_imports(snapshot_id,archive_sha256,collection)
                       VALUES(:s,:d,:name) ON CONFLICT DO NOTHING"""), {"s": sid, "d": digest, "name": collection})
    return {"snapshot_id": sid, "synthetic_commit": commit, "archive_sha256": digest, "collection": collection}
