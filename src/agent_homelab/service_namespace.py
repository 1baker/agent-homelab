"""Target-side custody for the dedicated Service release namespace."""

import fcntl
import hashlib
import os
import re
import stat
from contextlib import ExitStack, contextmanager
from pathlib import PurePosixPath

from .tailscale_policy import MAX_BODY, PolicyError

LOCK = "release.lock"
ACTIVE = "active-generation"
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_GEN = re.compile(r"generation-[a-f0-9]{32}")
_OPERATION = re.compile(r"[a-f0-9]{32}")


def _require(ok, code="SERVICE_DESTINATION_UNQUALIFIED"):
    if not ok:
        raise PolicyError(code)


def _path(value):
    path = PurePosixPath(value)
    _require(path.is_absolute() and path.anchor == "/" and str(path) == value and ".." not in path.parts)
    return path


def _identity(fd):
    info = os.fstat(fd)
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as fdinfo:
        mount = next((value.split()[1] for value in fdinfo if value.startswith("mnt_id:")), "")
    _require(mount.isdecimal())
    return {"device": info.st_dev, "inode": info.st_ino, "mount": int(mount)}


def _private(info, mode, kind):
    return kind(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == mode


@contextmanager
def _held_path(value):
    path = _path(value)
    _require(len(path.parts) > 1)
    with ExitStack() as stack:
        def opened(name, parent=None):
            fd = os.open(name, _DIR, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        fd = opened("/")
        chain = [_identity(fd)]
        with open("/proc/self/mountinfo", encoding="utf-8") as mountinfo:
            mount_roots = {int(row[0]): row[3] for row in (line.split() for line in mountinfo)}
        for name in path.parts[1:]:
            info = os.fstat(fd)
            mode = stat.S_IMODE(info.st_mode)
            # A root-owned sticky temporary ancestor protects children owned by
            # this executor. The Service destination parent itself must be private.
            _require(info.st_uid in {0, os.getuid()}
                     and (not mode & 0o022 or (info.st_uid == 0 and mode & stat.S_ISVTX)))
            previous = fd
            fd = opened(name, previous)
            chain.append(_identity(fd))
            if chain[-1]["mount"] != chain[-2]["mount"]:
                _require(mount_roots.get(chain[-1]["mount"]) == "/", "SERVICE_DESTINATION_MOUNT_ALIAS")
            if mode & 0o022:
                _require(os.fstat(fd).st_uid == os.getuid())
        _require(_private(os.fstat(fd), 0o700, stat.S_ISDIR))
        _require(chain[-2]["mount"] == chain[-1]["mount"], "SERVICE_DESTINATION_MOUNT_ALIAS")
        yield fd, chain


def _lock_identity(fd):
    info = os.fstat(fd)
    _require(_private(info, 0o600, stat.S_ISREG) and info.st_nlink == 1, "SERVICE_LOCK_UNQUALIFIED")
    return _identity(fd)


def namespace_binding(parent, host):
    """Read the Service parent and persistent lock only. Used by target qualification."""
    try:
        with _held_path(parent) as (fd, chain):
            lock = os.open(LOCK, _READ, dir_fd=fd)
            try:
                return {"parent": parent, "host": host, "ancestry": chain, "lock": _lock_identity(lock)}
            finally:
                os.close(lock)
    except (OSError, TypeError, ValueError) as exc:
        if isinstance(exc, PolicyError):
            raise
        raise PolicyError("SERVICE_DESTINATION_UNQUALIFIED") from None


def check_separate_paths(first, second):
    left, right = _path(first), _path(second)
    _require(
        not (left == right or left in right.parents or right in left.parents),
        "SERVICE_DESTINATION_OVERLAP",
    )


def check_disjoint(binding, incumbent):
    check_separate_paths(binding["parent"], incumbent["root"])
    service_chain = [(item["device"], item["inode"]) for item in binding["ancestry"]]
    incumbent_chain = [(item["device"], item["inode"]) for item in incumbent["ancestry"]]
    _require(service_chain and incumbent_chain and not (
        service_chain[-1] in incumbent_chain or incumbent_chain[-1] in service_chain
    ), "SERVICE_DESTINATION_OVERLAP")


class Namespace:
    """A target capability that remains valid only while its retained lock is held."""

    def __init__(self, binding, fd, lock):
        self.binding = binding
        self._fd = fd
        self._lock = lock

    def verify(self):
        try:
            current = namespace_binding(self.binding["parent"], self.binding["host"])
            _require(current == self.binding and _identity(self._fd) == current["ancestry"][-1]
                     and _lock_identity(self._lock) == current["lock"], "SERVICE_DESTINATION_DRIFT")
        except OSError:
            raise PolicyError("SERVICE_DESTINATION_DRIFT") from None

    def current(self):
        self.verify()
        try:
            fd = os.open(ACTIVE, _READ, dir_fd=self._fd)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(_private(info, 0o600, stat.S_ISREG) and info.st_nlink == 1)
            try:
                token = stream.read(64).decode("ascii")
            except UnicodeError:
                raise PolicyError("SERVICE_GENERATION_UNQUALIFIED") from None
        _require(_GEN.fullmatch(token), "SERVICE_GENERATION_UNQUALIFIED")
        with self.generation(token):
            pass
        return token

    @contextmanager
    def generation(self, token):
        self.verify()
        _require(_GEN.fullmatch(token), "SERVICE_GENERATION_UNQUALIFIED")
        fd = os.open(token, _DIR, dir_fd=self._fd)
        try:
            _require(_private(os.fstat(fd), 0o700, stat.S_ISDIR)
                     and _identity(fd)["mount"] == self.binding["ancestry"][-1]["mount"])
            yield fd
            self.verify()
        finally:
            os.close(fd)

    def stage(self, operation_id, files):
        self.verify()
        _require(_OPERATION.fullmatch(operation_id), "SERVICE_OPERATION_UNQUALIFIED")
        token = "generation-" + operation_id
        os.mkdir(token, 0o700, dir_fd=self._fd)
        with self.generation(token) as fd:
            for name, body in files.items():
                path = PurePosixPath(name)
                _require(path.parts and str(path) == name and not path.is_absolute() and ".." not in path.parts)
                _require(isinstance(body, bytes) and len(body) <= MAX_BODY)
                with ExitStack() as stack:
                    root = fd
                    for segment in path.parts[:-1]:
                        try:
                            os.mkdir(segment, 0o700, dir_fd=root)
                        except FileExistsError:
                            pass
                        root = os.open(segment, _DIR, dir_fd=root)
                        stack.callback(os.close, root)
                    self._write(root, path.name, body)
                    os.fsync(root)
            os.fsync(fd)
        os.fsync(self._fd)
        return token

    def _digest_fd(self, root):
        digest = hashlib.sha256()
        size = 0

        def add_tree(fd, prefix):
            nonlocal size
            for name in sorted(os.listdir(fd)):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(name, _DIR, dir_fd=fd)
                    try:
                        _require(_private(os.fstat(child), 0o700, stat.S_ISDIR)
                                 and _identity(child)["mount"] == self.binding["ancestry"][-1]["mount"])
                        add_tree(child, prefix + name + "/")
                    finally:
                        os.close(child)
                    continue
                handle = os.open(name, _READ, dir_fd=fd)
                with os.fdopen(handle, "rb") as stream:
                    current = os.fstat(stream.fileno())
                    _require(_private(current, 0o600, stat.S_ISREG) and current.st_nlink == 1)
                    body = stream.read(MAX_BODY - size + 1)
                size += len(body)
                _require(size <= MAX_BODY)
                digest.update((prefix + name).encode() + b"\0" + body + b"\0")

        add_tree(root, "")
        return digest.hexdigest()

    def generation_digest(self, token):
        with self.generation(token) as fd:
            return self._digest_fd(fd)

    def read_generation(self, fd):
        """Read the identity and bytes from a descriptor retained under custody."""
        self.verify()
        return _identity(fd), self._digest_fd(fd)

    @contextmanager
    def verified_generation(self, token, expected_sha256):
        with self.generation(token) as fd:
            _require(self._digest_fd(fd) == expected_sha256, "SERVICE_STAGED_ARTIFACT_MISMATCH")
            yield fd
            with self.generation(token) as readback_fd:
                _require(_identity(fd) == _identity(readback_fd), "SERVICE_STAGED_ARTIFACT_MISMATCH")

    @staticmethod
    def _write(fd, name, body):
        opened = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        with os.fdopen(opened, "wb") as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())

    def activate(self, token, operation_id, *, expected, expected_sha256, tree_fd):
        _require(_OPERATION.fullmatch(operation_id) and self.current() == expected, "SERVICE_GENERATION_DRIFT")
        if token is None:
            _require(expected is not None, "SERVICE_GENERATION_DRIFT")
            os.unlink(ACTIVE, dir_fd=self._fd)
        else:
            with self.verified_generation(token, expected_sha256) as current_fd:
                _require(tree_fd is not None and _identity(tree_fd) == _identity(current_fd),
                         "SERVICE_STAGED_ARTIFACT_MISMATCH")
                temporary = ".active-" + operation_id
                self._write(self._fd, temporary, token.encode("ascii"))
                self.verify()
                os.replace(temporary, ACTIVE, src_dir_fd=self._fd, dst_dir_fd=self._fd)
        os.fsync(self._fd)
        self.verify()


@contextmanager
def hold_namespace(binding):
    try:
        with _held_path(binding["parent"]) as (fd, chain):
            _require(chain == binding["ancestry"], "SERVICE_DESTINATION_DRIFT")
            lock = os.open(LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                _require(_lock_identity(lock) == binding["lock"], "SERVICE_LOCK_DRIFT")
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                namespace = Namespace(binding, fd, lock)
                namespace.verify()
                yield namespace
                namespace.verify()
            finally:
                os.close(lock)
    except (OSError, TypeError) as exc:
        raise PolicyError("SERVICE_DESTINATION_UNQUALIFIED") from exc
