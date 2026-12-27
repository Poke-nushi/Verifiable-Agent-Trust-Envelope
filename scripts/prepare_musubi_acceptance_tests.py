"""Fetch the fixed public inputs for portable MUSUBI acceptance tests.

This step fetches over HTTPS or revalidates saved inputs, checking every raw
SHA-256 before writing the new evidence directory. It does not execute the
fetched verifier, install packages, select live trust roots or create signatures.
The test commands use these saved inputs separately.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
from http.client import HTTPException, IncompleteRead, RemoteDisconnected
import os
from pathlib import Path
import socket
import stat
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, build_opener

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "reference/musubi-set2-receiving-sample"
sys.path.insert(0, str(SAMPLE))
from verify_acceptance import PINS  # noqa: E402
from acceptance_checks import (WAR_SOURCE_COMMIT, WAR_SOURCE_SHA256,
                               WAR143_SOURCE_COMMIT, WAR143_SOURCE_SHA256,
                               LEGACY_WAR_SOURCE_COMMIT, LEGACY_WAR_SOURCE_SHA256)  # noqa: E402

MAX_BYTES = 1024 * 1024
ATTEMPTS = 3
RETRY_DELAYS = (2, 4)
REQUEST_TIMEOUT = 30
FETCH_BUDGET = 180
RETRY_HTTP = frozenset((408, 429, 500, 502, 503, 504))
RETRY_ERRNO = frozenset((errno.ETIMEDOUT, errno.ECONNRESET, errno.ECONNABORTED,
                         errno.ECONNREFUSED, errno.EHOSTUNREACH, errno.ENETUNREACH))
ACCEPTANCE_BASE = (
    "https://raw.githubusercontent.com/babyblueviper1/"
    "preaction-governance-conformance/235aaabc45ebe6fa36dd02ca2cd6a44a69297d93/"
    "examples/hs51-acceptance-set/"
)
WAR_BASE = (
    "https://raw.githubusercontent.com/maximusrufus/work-acceptance-record/"
    + WAR_SOURCE_COMMIT + "/"
)
LEGACY_WAR_BASE = (
    "https://raw.githubusercontent.com/maximusrufus/work-acceptance-record/"
    + LEGACY_WAR_SOURCE_COMMIT + "/"
)
WAR143_BASE = (
    "https://raw.githubusercontent.com/maximusrufus/work-acceptance-record/"
    + WAR143_SOURCE_COMMIT + "/"
)
LOCAL = {
    "sources/context/bundle.json": SAMPLE / "sample/originals/workers/hs-ledger/"
    "nenrin/musubi-v0/ca2a-companion-v0/pilot51/set2/bundle.json",
    "sources/context/audit-selection.json": SAMPLE / "sample/audit-selection.json",
}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Returning None lets urllib raise the original 3xx HTTPError.
        return None


OPENER = build_opener(NoRedirect)


def transient(error):
    if isinstance(error, HTTPError):
        return error.code in RETRY_HTTP
    if isinstance(error, URLError):
        error = error.reason
    if isinstance(error, socket.gaierror):
        return error.errno == socket.EAI_AGAIN
    return (isinstance(error, (TimeoutError, IncompleteRead, RemoteDisconnected))
            or isinstance(error, OSError) and error.errno in RETRY_ERRNO)


def fetch(url, name, deadline):
    for attempt in range(1, ATTEMPTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("fetch time budget exhausted: " + name)
        try:
            with OPENER.open(url, timeout=min(REQUEST_TIMEOUT, remaining)) as response:
                if response.geturl() != url:
                    raise ValueError("unexpected redirect: " + name)
                raw = response.read(MAX_BYTES + 1)
            if time.monotonic() >= deadline:
                raise ValueError("fetch time budget exhausted: " + name)
            if len(raw) > MAX_BYTES:
                raise ValueError("test input exceeds size limit: " + name)
            return raw
        except (OSError, HTTPException) as exc:
            # Do not echo remote error bodies, URLs or OS exception text.
            detail = f"HTTP {exc.code}" if isinstance(exc, HTTPError) else type(exc).__name__
            retry = transient(exc)
            if isinstance(exc, HTTPError):
                exc.close()
                if exc.geturl() != url:
                    raise ValueError("unexpected redirect: " + name) from None
            if not retry or attempt == ATTEMPTS:
                stop = "retry limit reached" if retry else "not retryable"
                raise ValueError(f"fetch failed: {name}: {detail}; "
                                 f"attempt {attempt}/{ATTEMPTS}; {stop}") from None
            delay = RETRY_DELAYS[attempt - 1]
            if time.monotonic() + delay >= deadline:
                raise ValueError("fetch time budget exhausted: " + name) from None
            print(f"Retrying {name}: {detail}; attempt {attempt}/{ATTEMPTS}; wait {delay}s",
                  file=sys.stderr)
            time.sleep(delay)


def checked_bytes(raw, name, expected):
    if len(raw) > MAX_BYTES:
        raise ValueError("test input exceeds size limit: " + name)
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("test input hash mismatch: " + name)
    return raw


def read_input(path, name):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("test input must be a regular file: " + name)
    with path.open("rb") as source:
        return source.read(MAX_BYTES + 1)


def check_reuse_tree(root, pins):
    """Accept only the expected tree, with no links, special files or extras."""
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError("reused inputs must be a directory, not a link")
    directories = {parent.as_posix() for name in pins for parent in Path(name).parents
                   if parent != Path(".")}
    found = set()

    def failed(error):
        raise error

    for folder, dirs, files in os.walk(root, followlinks=False, onerror=failed):
        for entry in dirs + files:
            path = Path(folder) / entry
            name = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if name in directories and stat.S_ISDIR(mode):
                continue
            if name not in pins or not stat.S_ISREG(mode):
                label = name if name in pins or name in directories else "<unlisted path>"
                raise ValueError("unexpected path or file type in reused inputs: " + label)
            found.add(name)
    missing = pins.keys() - found
    if missing:
        raise ValueError("missing reused test input: " + sorted(missing)[0])


def prepare(output, reuse_inputs=None):
    if output.exists() or output.is_symlink():
        raise ValueError("evidence output must be a new directory")
    pins = dict(PINS, **{"sources/war/verifier/war_verify.py": WAR_SOURCE_SHA256,
                        "sources/war143/verifier/war_verify.py": WAR143_SOURCE_SHA256,
                        "sources/war-legacy/verifier/war_verify.py": LEGACY_WAR_SOURCE_SHA256})
    for name in pins:
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != name or "\\" in name:
            raise ValueError("unsafe test input path")
    if reuse_inputs is not None:
        check_reuse_tree(reuse_inputs, pins)
    deadline = time.monotonic() + FETCH_BUDGET
    files = {}
    for name, expected in pins.items():
        if reuse_inputs is not None:
            raw = read_input(reuse_inputs / name, name)
        elif name in LOCAL:
            raw = read_input(LOCAL[name], name)
        elif name.startswith("sources/acceptance/"):
            raw = fetch(ACCEPTANCE_BASE + name.removeprefix("sources/acceptance/"), name, deadline)
        elif name.startswith("sources/war-legacy/"):
            raw = fetch(LEGACY_WAR_BASE + name.removeprefix("sources/war-legacy/"), name, deadline)
        elif name.startswith("sources/war143/"):
            raw = fetch(WAR143_BASE + name.removeprefix("sources/war143/"), name, deadline)
        elif name.startswith("sources/war148/"):
            raw = fetch(WAR_BASE + name.removeprefix("sources/war148/"), name, deadline)
        elif name.startswith("sources/war/vectors/"):
            raw = fetch(LEGACY_WAR_BASE + name.removeprefix("sources/war/"), name, deadline)
        elif name.startswith("sources/war/"):
            raw = fetch(WAR_BASE + name.removeprefix("sources/war/"), name, deadline)
        else:
            raise ValueError("unmapped test input: " + name)
        files[name] = checked_bytes(raw, name, expected)
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return len(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--reuse-inputs", type=Path,
                        help="revalidate a complete saved input tree without network access")
    args = parser.parse_args()
    try:
        count = prepare(args.output, args.reuse_inputs)
        print(f"Prepared {count} hash-verified test inputs; no verifier executed.")
    except (OSError, ValueError) as exc:
        print(f"Acceptance test preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
