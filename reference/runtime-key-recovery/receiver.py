"""A single local receiver with a durable journal and an at-most-once file effect."""
from __future__ import annotations

from contextlib import closing, contextmanager
import ctypes
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import time
import uuid

from recovery import (JOURNAL_FORMAT, MAX_EVENT, History, authenticate, b64, check_file_readback,
                      check_request_input, checkpoint, decode, encode, exact, need, replay_event)
from admission import make_policy
from contract import VerificationUnavailable, exclusive_write, safe_read
from demo_contract import FILE_RE, validate_operation
from read_migration_evidence import ReaderUnsupported

SCHEMA = """
CREATE TABLE identity (store_id TEXT PRIMARY KEY, selection_sha256 TEXT NOT NULL);
CREATE TABLE journal (id INTEGER PRIMARY KEY, original BLOB NOT NULL,
                      recovery_slot INTEGER UNIQUE CHECK(recovery_slot = 1),
                      accepted_operation TEXT UNIQUE);
"""


@contextmanager
def directory_lock(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def try_rename_exclusive(staged, root):
    """Return False when the platform or filesystem lacks exclusive directory rename."""
    # renameat2(RENAME_NOREPLACE) and renameatx_np(RENAME_EXCL) need only
    # write and search permission on the parent. AT_FDCWD differs by platform.
    native = {"linux": ("renameat2", -100, 1), "darwin": ("renameatx_np", -2, 4)}
    if sys.platform not in native:
        return False
    name, cwd_fd, flag = native[sys.platform]
    rename = getattr(ctypes.CDLL(None, use_errno=True), name, None)
    if rename is None:
        return False
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(cwd_fd, os.fsencode(staged), cwd_fd, os.fsencode(root), flag) == 0:
        return True
    error = ctypes.get_errno()
    if error in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
        return False
    if error in (errno.EEXIST, errno.ENOTEMPTY):
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), root)
    raise OSError(error, os.strerror(error), root)


def check_receiver_policy(policy):
    """Check the pinned file-set policy before new work. Replay keeps the original decision rules."""
    need(isinstance(policy, dict), "invalid receiver policy")
    names = policy.get("allowed_output_names")
    need(isinstance(names, list) and all(isinstance(name, str) and FILE_RE.fullmatch(name) for name in names)
         and names == sorted(set(names)), "invalid receiver policy field allowed_output_names")
    need(type(policy.get("require_new_permit")) is bool, "invalid receiver policy field require_new_permit")
    expected = make_policy(require_new_permit=policy["require_new_permit"])
    expected["allowed_output_names"] = names
    need(policy == expected, "unsupported receiver policy")


class Receiver:
    """The application supplies its own selection and retained store anchor on reopen."""
    @classmethod
    def create(cls, root, trust, *, clock=None, predecessor=None):
        check_receiver_policy(trust.data["policy"])
        need(trust.has_predecessor == (predecessor is not None), "predecessor required by selection or unexpected")
        root = root.absolute()
        parent = root.parent.resolve(strict=True)
        if os.path.lexists(root):
            raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), root)
        # A failure before publication leaves the requested name available for retry.
        with tempfile.TemporaryDirectory(dir=parent, prefix=".vate-init-") as temp:
            staged = Path(temp) / "receiver"
            staged.mkdir(mode=0o700)
            (staged / "sandbox").mkdir(mode=0o700)
            (staged / "status").mkdir(mode=0o700)
            db = staged / "receiver.sqlite3"
            store = str(uuid.uuid4())
            with closing(sqlite3.connect(db)) as c:
                c.executescript(SCHEMA)
                c.execute("INSERT INTO identity VALUES (?,?)", (store, trust.digest))
                c.commit()
            meta = db.stat()
            anchor = {"store_id": store, "selection_sha256": trust.digest, "device": meta.st_dev, "inode": meta.st_ino}
            receiver = cls(staged, trust, anchor, clock=clock, predecessor=predecessor)
            if not try_rename_exclusive(staged, root):
                # Serialize cooperating creators on filesystems without exclusive rename.
                with directory_lock(parent):
                    if os.path.lexists(root):
                        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), root)
                    staged.rename(root)
            receiver.root = root
            return receiver

    def __init__(self, root, trust, anchor, *, clock=None, predecessor=None):
        self.root, self.trust, self.anchor = root.absolute(), trust, anchor
        exact(anchor, {"store_id", "selection_sha256", "device", "inode"})
        need(anchor["selection_sha256"] == trust.digest, "wrong receiver selection")
        self.clock = clock or (lambda: int(time.time()))
        self.boot = str(uuid.uuid4())
        self._history = None
        self._verified_count = 0
        self._verified_digest = hashlib.sha256().digest()
        opening = {"boot": self.boot, "context": self.trust.digest, "store_id": anchor["store_id"],
                   "journal_format": JOURNAL_FORMAT}
        if predecessor is not None:
            opening["predecessor"] = predecessor
        self._record("open", opening)

    def locked(self):
        # Fence the interval from acceptance commit through local file read-back.
        return directory_lock(self.root)

    @contextmanager
    def connection(self, *, readonly=False):
        db = self.root / "receiver.sqlite3"
        meta = db.lstat()
        need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
             (meta.st_dev, meta.st_ino) == (self.anchor["device"], self.anchor["inode"]),
             "receiver store replaced")
        mode = "ro" if readonly else "rw"
        with closing(sqlite3.connect(db.as_uri() + "?mode=" + mode, uri=True, isolation_level=None)) as c:
            ident = c.execute("SELECT store_id,selection_sha256 FROM identity").fetchall()
            need(ident == [(self.anchor["store_id"], self.trust.digest)], "different receiver store")
            if not readonly:
                c.execute("PRAGMA synchronous=FULL")
            yield c

    def _committed_history(self, c, *, output=None):
        # Reuse decisions only for the byte-identical prefix this instance verified.
        # Detach the mutable state so a failed replay or append cannot leave
        # partially applied decisions in the cache.
        state, self._history = self._history, None
        reuse = self._verified_count if state is not None else 0
        if state is None:
            state = History(self.trust)
        digest, count = hashlib.sha256(), 0
        for count, (index, original) in enumerate(c.execute("SELECT id,original FROM journal ORDER BY id"), 1):
            need(index == count, "journal gap")
            line = original + b"\n"
            digest.update(line)
            if index == self._verified_count:
                need(digest.digest() == self._verified_digest, "verified journal prefix changed")
            if index > reuse:
                replay_event(state, original, index)
            if output is not None:
                output.write(line)
        need(count >= self._verified_count, "verified journal prefix truncated")
        return state, count, digest

    def _remember_verified(self, state, count, digest):
        self._history, self._verified_count, self._verified_digest = state, count, digest.digest()

    def _append(self, kind, data):
        # Called under the directory lock. Validate the presented originals, then decide
        # from the committed history under the same write transaction as the new event.
        raw = encode(data)
        need(len(raw) <= MAX_EVENT // 2, "input exceeds sample size limit")
        data = decode(raw)
        checked = authenticate(self.trust, kind, data, JOURNAL_FORMAT)
        with self.connection() as c:
            c.execute("BEGIN IMMEDIATE")
            state, count, digest = self._committed_history(c)
            need(kind == "open" or state.boot == self.boot, "receiver instance superseded")
            now = self.clock()
            result = state.apply(kind, data, checked, now, count + 1)
            event = encode({"index": count + 1, "kind": kind, "at": now, "input": data, "result": result})
            need(len(event) <= MAX_EVENT, "event exceeds sample size limit")
            recorded = decode(event)  # The complete record must fit the offline reader's JSON domain.
            outcome = result.get("outcome")
            op = data["operation"]["operation_key"] if outcome == "accepted" else None
            c.execute("INSERT INTO journal VALUES (?,?,?,?)",
                      (count + 1, event, 1 if outcome == "replacement_registered" else None, op))
            c.commit()
            digest.update(event + b"\n")
            self._remember_verified(state, count + 1, digest)
            if outcome == "operation_already_accepted":
                # The live response can point to the first acceptance without changing journal bytes.
                first = state.accepted[data["operation"]["operation_key"]]
                return {**recorded["result"], "first_receipt_sha256": first["receipt_sha256"]}
            return recorded["result"]  # Caller-owned copy, including any issued challenge.

    def _record(self, kind, data):
        with self.locked():
            return self._append(kind, data)

    def challenge(self, purpose):
        # Older stores can still record revocations and export their original history.
        check_receiver_policy(self.trust.data["policy"])
        return self._record("challenge", {"boot": self.boot, "purpose": purpose, "nonce": str(uuid.uuid4())})

    def notify(self, signed_status):
        need(signed_status is None or (isinstance(signed_status, str) and signed_status.isascii()),
             "signed status must be ASCII")
        return self._record("status", {"status": signed_status})

    def recover(self, nonce, grant, public_key, proof):
        with self.locked():
            return self._request("recover", {"nonce": nonce, "grant": grant, "public_key": public_key, "proof": proof})

    def pull_status(self, public_key):
        try:
            fingerprint = self.trust.runtime_key(public_key)
            directory = self.root / "status"
            need(stat.S_ISDIR(directory.lstat().st_mode), "unsafe status source")
            return safe_read(directory / (fingerprint + ".jws"), 65536).decode("ascii")
        except (OSError, ValueError):
            return None

    def _request(self, kind, data):
        # A caller can submit a nonce without asking this instance for a challenge.
        check_receiver_policy(self.trust.data["policy"])
        # The caller holds the directory lock across both commits. A verified
        # status survives an unusable ticket, an unrelated verifier outage or a
        # later request transaction that rolls back.
        data["status_event"] = None
        check_request_input(kind, data, JOURNAL_FORMAT)
        try:
            key = self.trust.runtime_key(data["public_key"])
        except ValueError:
            key = None
        if key is not None:
            observation = self._append("source_status", {"key": key, "status": self.pull_status(data["public_key"])})
            data["status_event"] = observation["event"]
        return self._append(kind, data)

    def submit(self, nonce, operation, permit, public_key, proof):
        # Use the same owned operation bytes for admission and for the later file effect.
        operation = decode(encode(operation))
        with self.locked():
            data = {"nonce": nonce, "operation": operation, "permit": permit, "public_key": public_key,
                    "proof": proof}
            result = self._request("submit", data)
            if result["outcome"] != "accepted":
                return result
            # Acceptance is already durable. No recovery, retry or export repeats these writes.
            receipt_sha256 = result["receipt_sha256"]
            stage = "write_or_readback"
            try:
                files = self._write_files(operation)
                check_file_readback(operation, files)
                stage = "journal_append"
                effect = self._append("effect", {"operation_key": operation["operation_key"], "nonce": nonce,
                                                 "receipt_sha256": receipt_sha256, "file_bytes": files})
            except (OSError, ValueError, sqlite3.Error, VerificationUnavailable, ReaderUnsupported):
                # The append may have committed. Only replay can establish a recorded effect.
                effect = {"outcome": "accepted_effect_unknown", "effect_failure_stage": stage}
            return {**effect, "receipt_sha256": receipt_sha256}

    def _write_files(self, operation):
        validate_operation(operation, self.trust.data["resource"])
        sandbox = self.root / "sandbox"
        need(stat.S_ISDIR(sandbox.lstat().st_mode), "unsafe sandbox")
        target = sandbox / operation["operation_key"]
        target.mkdir(mode=0o700, exist_ok=False)
        for item in operation["target"]["files"]:
            exclusive_write(target / item["name"], item["text"].encode("utf-8"))
        for directory in (target, sandbox):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return {path.name: b64(safe_read(path, 4096)) for path in sorted(target.iterdir())}

    def export(self, destination):
        """Publish a verified snapshot and return its checkpoint for independent retention."""
        temp = destination.with_name("." + destination.name + "." + str(uuid.uuid4()))
        # An export may verify a suffix written by another instance. Serialize
        # access to the remembered prefix just as for an append.
        with self.locked(), self.connection(readonly=True) as c:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                with os.fdopen(fd, "wb") as output:
                    c.execute("BEGIN")
                    state, count, digest = self._committed_history(c, output=output)
                    self._remember_verified(state, count, digest)
                    output.flush()
                    os.fsync(output.fileno())
                os.link(temp, destination)
                return checkpoint(self.trust, count, digest.hexdigest())
            finally:
                temp.unlink(missing_ok=True)
