"""Streaming ZIP intake. Build Git objects without extracting repository paths."""
from hashlib import file_digest, sha256
from http.client import HTTPSConnection
from shutil import copyfileobj
from tempfile import TemporaryFile
import os
from pathlib import Path
import re
import stat
import subprocess
import unicodedata
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
import zlib

from sqlalchemy import Engine, text

from .store import import_commit



def import_github(db, url: str):
    match = re.fullmatch(r"https://github\.com/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,104})/?", url.strip(), re.I)
    if not match:
        raise ValueError("Enter a public repository URL such as https://github.com/owner/repo")
    owner, repo = match.groups()
    repo = repo.removesuffix(".git")
    if repo in {"", ".", ".."}:
        raise ValueError("Invalid repository name")
    connection = HTTPSConnection("codeload.github.com", timeout=30)
    try:
        connection.request("GET", f"/{owner}/{repo}/zip/HEAD")
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"GitHub returned HTTP {response.status}. Check that the repository is public and has a default branch.")
        slug = re.sub(r"[^a-zA-Z0-9_-]", "-", f"{owner}-{repo}")
        digest = sha256(f"{owner}/{repo}".lower().encode()).hexdigest()[:12]
        with TemporaryFile() as stream:
            copyfileobj(response, stream)
            return import_stream(db, stream, f"gh-{slug[:47]}-{digest}")
    finally:
        connection.close()


def members(archive):
    files = []
    entries, paths = set(), {}
    for item in archive.infolist():
        name = item.orig_filename.removesuffix("/")
        parts = name.split("/")
        if (len(name.encode()) > 1024 or any(ord(ch) < 32 or ch in "\\:" for ch in name)
                or any(p.casefold() in {"", ".", "..", ".git"} for p in parts)):
            raise ValueError("Unsafe ZIP path")
        mode = item.external_attr >> 16
        directory = item.is_dir()
        if stat.S_ISLNK(mode):
            continue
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
        if not directory:
            files.append((name, b"100755" if mode & 0o111 else b"100644", item))
    if not files:
        raise ValueError("ZIP contains no regular files")
    return sorted(files)


def import_zip(db, path, collection):
    with path.open("rb") as stream:
        return import_stream(db, stream, collection)


def import_stream(db, stream, collection):
    stream.seek(0)
    digest = file_digest(stream, "sha256").hexdigest()
    try:
        with ZipFile(stream) as archive:
            return store_archive(db, archive, digest, collection)
    except (BadZipFile, EOFError, RuntimeError, zlib.error) as exc:
        raise ValueError("Invalid ZIP archive") from exc


def store_archive(db, archive, digest, collection):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", collection):
        raise ValueError("Collection must be a short alphanumeric name (hyphens and underscores allowed)")
    collection = collection.lower()
    files = members(archive)
    store = Path(os.environ.get("VULNTRACE_ARCHIVE_DIR", "~/.local/share/vulntrace/archives")).expanduser().resolve()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = store / collection
    ref = "refs/vulntrace/zip/" + digest
    env = {"PATH": os.defpath, "LC_ALL": "C", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args: str, stdin=None) -> bytes:
        proc = subprocess.run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args],
                              stdin=stdin, capture_output=True, env=env, timeout=60)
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
            with TemporaryFile() as commands:
                commands.write(f"commit {ref}\ncommitter VulnTrace <archive@localhost> 1 +0000\n".encode())
                commands.write(b"data 11\nZIP capture\ndeleteall\n")
                for name, mode, item in files:
                    quoted = "".join(f"\\{v:03o}" for v in name.encode()).encode()
                    commands.write(b'M ' + mode + b' inline "' + quoted + b'"\n')
                    commands.write(f"data {item.file_size}\n".encode())
                    with archive.open(item) as source:
                        copyfileobj(source, commands)
                    commands.write(b"\n")
                commands.write(b"\ndone\n")
                commands.seek(0)
                git("fast-import", "--quiet", "--done", stdin=commands)
        commit = git("rev-parse", ref).decode()
    # Archive provenance and the index are published in the same transaction.
    with db.begin() as c:
        sid = import_commit(c, root, commit, archive_input=True)
        c.execute(text("""INSERT INTO archive_imports(snapshot_id,archive_sha256,collection)
                       VALUES(:s,:d,:name) ON CONFLICT DO NOTHING"""), {"s": sid, "d": digest, "name": collection})
    return {"snapshot_id": sid, "synthetic_commit": commit, "archive_sha256": digest, "collection": collection}
