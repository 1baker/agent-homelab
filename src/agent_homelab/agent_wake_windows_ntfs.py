"""Store Windows return-proof state through an injected, retained-handle NTFS API."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct

from .agent_wake import WAKE_RECORD_BYTES

JOURNAL_HEADER = b"AGENT-WAKE NTFS JOURNAL V1\n"
_FRAME_BODY = Struct(f"<QH{WAKE_RECORD_BYTES}s")
_DIGEST_BYTES = sha256().digest_size
_FRAME_BYTES = _FRAME_BODY.size + _DIGEST_BYTES
_MAX_FILE_BYTES = 2**63 - 1


@dataclass(frozen=True)
class NTFSIdentity:
    volume_serial: int
    file_id: bytes
    owner_sid: str
    dacl_sha256: bytes


@dataclass(frozen=True)
class NTFSHandleInfo:
    """Exact observations on one handle, including a present, protected DACL."""

    identity: NTFSIdentity
    filesystem: str
    kind: str
    reparse: bool


def _valid_identity(identity):
    return (
        type(identity) is NTFSIdentity
        and type(identity.volume_serial) is int
        and 0 < identity.volume_serial < 2**64
        and type(identity.file_id) is bytes
        and len(identity.file_id) == 16
        and any(identity.file_id)
        and type(identity.owner_sid) is str
        and bool(identity.owner_sid)
        and type(identity.dacl_sha256) is bytes
        and len(identity.dacl_sha256) == _DIGEST_BYTES
    )


def _valid_image(image):
    return type(image) is bytes and 0 < len(image) <= WAKE_RECORD_BYTES


def _frame(ordinal, image):
    body = _FRAME_BODY.pack(ordinal, len(image), image)
    return body + sha256(body).digest()


class WindowsNTFSProofStore:
    """Append complete journal images to one already provisioned backing file.

    The injected API retains an already qualified, no-reparse directory chain
    and the fixed backing file for this store's lifetime. `inspect(handle)`
    queries the retained object, and `is_fixed_child(directory, file)` must
    positively identify the designated, unaliased file relative to that directory
    and recheck the retained no-reparse chain.
    `lock(file)` holds an exclusive lock across callers, including calls on the
    same handle. The qualified binding excludes other writers and rollback.
    The remaining operations use the retained file: `size(file)`,
    `read_at(file, offset, count)`, `write_at(file, offset, data)` (byte count),
    and `flush(file)` (True only for confirmed durability). API failures raise.

    A file provisioned with exactly JOURNAL_HEADER is the initial empty state.
    A damaged or incomplete tail blocks access. It is never removed here.
    """

    def __init__(self, api, *, directory, file, directory_pin, file_pin):
        if (
            not _valid_identity(directory_pin)
            or not _valid_identity(file_pin)
            or directory_pin.volume_serial != file_pin.volume_serial
            or directory_pin.owner_sid != file_pin.owner_sid
            or directory_pin.file_id == file_pin.file_id
        ):
            raise ValueError("invalid Windows NTFS proof store pins")
        self._api = api
        self._directory = directory
        self._file = file
        self._directory_pin = directory_pin
        self._file_pin = file_pin

    def _verify_handles(self):
        for handle, pin, kind in (
            (self._directory, self._directory_pin, "directory"),
            (self._file, self._file_pin, "file"),
        ):
            info = self._api.inspect(handle)
            if (
                type(info) is not NTFSHandleInfo
                or not _valid_identity(info.identity)
                or info.identity != pin
                or type(info.filesystem) is not str
                or info.filesystem != "NTFS"
                or type(info.kind) is not str
                or info.kind != kind
                or info.reparse is not False
            ):
                raise PermissionError("Windows NTFS proof store handle changed or unqualified")
        if self._api.is_fixed_child(self._directory, self._file) is not True:
            raise PermissionError("Windows NTFS proof store child binding unconfirmed")

    @contextmanager
    def _locked(self):
        self._verify_handles()
        with self._api.lock(self._file):
            self._verify_handles()
            yield

    def _read_exact(self, offset, count):
        data = self._api.read_at(self._file, offset, count)
        if type(data) is not bytes or len(data) != count:
            raise OSError("incomplete Windows NTFS proof store read")
        return data

    def _terminal(self):
        size = self._api.size(self._file)
        header_size = len(JOURNAL_HEADER)
        if type(size) is not int or not header_size <= size <= _MAX_FILE_BYTES:
            raise OSError("invalid Windows NTFS proof store size")
        ordinal, remainder = divmod(size - header_size, _FRAME_BYTES)
        if remainder or self._read_exact(0, header_size) != JOURNAL_HEADER:
            raise OSError("invalid Windows NTFS proof store header or tail alignment")
        if ordinal == 0:
            return size, ordinal, None

        frame = self._read_exact(size - _FRAME_BYTES, _FRAME_BYTES)
        position, length, body_image = _FRAME_BODY.unpack(frame[: _FRAME_BODY.size])
        image = body_image[:length]
        if position != ordinal or not 0 < length <= WAKE_RECORD_BYTES or frame != _frame(ordinal, image):
            raise OSError("invalid Windows NTFS proof store terminal record")
        return size, ordinal, image

    def _flush(self):
        if self._api.flush(self._file) is not True:
            raise OSError("Windows NTFS proof store flush unconfirmed")

    def _flush_and_recheck(self, state):
        self._verify_handles()
        self._flush()
        if self._terminal() != state:
            raise OSError("Windows NTFS proof store changed during flush")
        self._verify_handles()

    def load(self):
        """Return the exact durable terminal image or the provisioned empty state."""
        with self._locked():
            state = self._terminal()
            self._flush_and_recheck(state)
            return state[2]

    def replace(self, expected, new):
        """Append once if the terminal image matches and confirm durable readback."""
        if (expected is not None and not _valid_image(expected)) or not _valid_image(new):
            raise ValueError("invalid Windows NTFS proof store image")
        with self._locked():
            size, ordinal, current = self._terminal()
            self._verify_handles()
            if current != expected:
                return False
            if size > _MAX_FILE_BYTES - _FRAME_BYTES:
                raise OSError("Windows NTFS proof store has no append space")
            frame = _frame(ordinal + 1, new)
            written = self._api.write_at(self._file, size, frame)
            if type(written) is not int or written != len(frame):
                raise OSError("short Windows NTFS proof store append")
            committed_state = (size + len(frame), ordinal + 1, new)
            if self._terminal() != committed_state:
                raise OSError("Windows NTFS proof store append readback mismatch")
            self._flush_and_recheck(committed_state)
            return True
