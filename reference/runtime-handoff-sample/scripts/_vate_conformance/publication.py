"""CLI, output conflict checks and staged publication of report pairs."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any

from . import vate_inputs as _inputs
from .json_codec import SHA256_HEX_RE, digest_descriptor, digest_descriptors_match
from .contracts import PROFILE
from .artifact_access import (
    BUNDLE_VERIFICATION_VERSION, CONFORMANCE_REPORT_VERSION, CORPUS_INDEX_FILENAME,
    CORPUS_INDEX_VERSION, IMPLEMENTATION_REPORT_VERSION, case_artifacts, read_json,
    resolve_artifact_path, usable_path_text,
)
from .sut_artifacts import (
    GENERATED_ARTIFACT_NAMES, SUT_ARTIFACT_MODE_GENERATED, generated_receipt_names,
    resolve_sut_generated_artifact_path, submitted_relative_path,
)
from .corpus import (
    _CorpusSnapshot, case_file_name, check_referenced_paths, corpus_json_files,
    load_corpus_case_records, prepared_inputs,
)
from .fixtures import make_corpus_index
from .comparison import _compare_sut_results, _run_corpus
from .bundle import (
    _PROOF_FORMATS, _PROOF_TARGETS, _PUBLICATION_IMMUTABILITY, _validate_nonblank_args,
    bundle_verification_contract_failures, make_implementation_report, verify_report_bundle,
)

# The facade supplies a view restricted to this layer before module execution.
seams: Any

__all__ = (
    "write_json", "add_implementation_report_args", "parse_args", "validate_args", "ReportInputs",
    "destination_key", "destination_conflict", "replaceable_output", "report_path_error",
    "check_report_paths", "link_or_copy_new", "publish_reports", "write_reports",
    "write_comparison_diagnostic", "main",
)


def _json_payload(data: dict[str, Any]) -> str:
    return json.dumps(data, allow_nan=False, indent=2, sort_keys=True) + "\n"


def write_json(path: Path, data: dict[str, Any]) -> None:
    payload = _json_payload(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        stream.write(payload)


def _add_text_argument(parser: argparse.ArgumentParser, option: str, **kwargs: Any) -> None:
    # argparse keeps only the last occurrence. Validate each one before storage.
    def nonblank(value: str) -> str:
        if not value.strip():
            parser.error(f"{option} must be a non-blank string")
        return value

    parser.add_argument(option, type=nonblank, **kwargs)


def add_implementation_report_args(parser: argparse.ArgumentParser, *, include_identity: bool) -> None:
    _add_text_argument(parser, "--implementation-report", help="optional path to write an implementation report")
    _add_text_argument(parser, "--implementation-report-uri",
                       help="durable URI where the implementation report will be published")
    _add_text_argument(parser, "--publication-controlled-origin",
                       help="origin or repository namespace controlled by the implementer")
    _add_text_argument(parser, "--publication-published-at", help="publication timestamp for the implementation report")
    _add_text_argument(
        parser, "--publication-immutability",
        choices=_PUBLICATION_IMMUTABILITY,
        help="immutability level of the published implementation report URI",
    )
    _add_text_argument(
        parser, "--proof-format",
        choices=_PROOF_FORMATS,
        help="optional external proof format for the report or release bundle",
    )
    _add_text_argument(parser, "--proof-uri", help="URI of an optional external proof artifact")
    _add_text_argument(parser, "--proof-key-ref", help="key or identity reference for the optional external proof")
    _add_text_argument(
        parser, "--proof-covered-artifact",
        choices=_PROOF_TARGETS,
        help="artifact covered by the optional external proof",
    )
    _add_text_argument(parser, "--conformance-report-uri")
    if include_identity:
        _add_text_argument(parser, "--implementation-name", default="VATE reference artifact checker")
        _add_text_argument(parser, "--implementation-type", default="reference-artifact-checker")
        _add_text_argument(parser, "--implementation-version", default="0.2")
        _add_text_argument(parser, "--implementation-language", default="Python 3 standard library")
        _add_text_argument(parser, "--implementation-repo")
        _add_text_argument(parser, "--implementation-commit")
        _add_text_argument(parser, "--environment")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check VATE AL2 v0.3 fixture artifacts or compare external SUT results")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run = subparsers.add_parser("run", help="check repository fixture artifacts with the reference runner")
    _add_text_argument(run, "--corpus-root", required=True, help="corpus root containing cases/")
    _add_text_argument(run, "--report", required=True, help="path to write the machine-readable report")
    add_implementation_report_args(run, include_identity=True)
    index = subparsers.add_parser("index", help="write a language-neutral corpus index")
    _add_text_argument(index, "--corpus-root", required=True, help="corpus root containing cases/")
    _add_text_argument(index, "--out", required=True, help="path to write the corpus index")
    compare = subparsers.add_parser("compare", help="compare external SUT results against a corpus snapshot")
    _add_text_argument(compare, "--corpus-root", required=True, help="corpus root containing cases/")
    _add_text_argument(compare, "--sut-results", required=True, help="path to SUT result JSON")
    _add_text_argument(compare, "--report", required=True, help="path to write the comparison report")
    add_implementation_report_args(compare, include_identity=False)
    verify_bundle = subparsers.add_parser("verify-bundle", help="verify a report bundle digest chain")
    _add_text_argument(verify_bundle, "--corpus-root", required=True, help="corpus root containing corpus.json and cases/")
    _add_text_argument(verify_bundle, "--sut-results", help="optional SUT result JSON for external comparison bundles")
    _add_text_argument(verify_bundle, "--conformance-report", required=True, help="path to the conformance report JSON")
    _add_text_argument(verify_bundle, "--implementation-report", required=True,
                       help="path to the implementation report JSON")
    _add_text_argument(verify_bundle, "--report", required=True, help="path to write the bundle verification report")
    return parser.parse_args()


def validate_args(args: argparse.Namespace) -> None:
    try:
        _validate_nonblank_args(args, cli=True)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None

    publication_metadata_args = [
        getattr(args, "publication_controlled_origin", None),
        getattr(args, "publication_published_at", None),
        getattr(args, "publication_immutability", None),
        getattr(args, "proof_uri", None),
    ]
    if any(publication_metadata_args) and not getattr(args, "implementation_report", None):
        raise SystemExit("publication and proof metadata require --implementation-report")
    if any(publication_metadata_args) and not getattr(args, "implementation_report_uri", None):
        raise SystemExit("publication and proof metadata require --implementation-report-uri")
    if any(publication_metadata_args) and not getattr(args, "conformance_report_uri", None):
        raise SystemExit("publication and proof metadata require --conformance-report-uri")

    proof_metadata_args = [
        getattr(args, "proof_format", None),
        getattr(args, "proof_key_ref", None),
        getattr(args, "proof_covered_artifact", None),
    ]
    if any(proof_metadata_args) and not getattr(args, "proof_uri", None):
        raise SystemExit("--proof-format, --proof-key-ref, and --proof-covered-artifact require --proof-uri")


class ReportInputs:
    """Collect names to preserve independently of validation and digest coverage."""

    def __init__(self) -> None:
        self.files: set[Path] = set()
        self.unread_directories: set[Path] = set()
        self.unread_lists: set[Path] = set()
        self.unidentified_case_inputs: list[str] = []

    def add_corpus_manifest(self, source: Path, *, implementation: bool = False,
                            rebuilding: bool = False) -> None:
        """Reserve both current and archived names, even in a partially damaged list."""
        try:
            # A corpus need not have been indexed yet. A listed but unreadable
            # index, or an unavailable implementation report, is different.
            try:
                mode = source.stat().st_mode
            except FileNotFoundError:
                if implementation or source.is_symlink():
                    self.unread_lists.add(source)
                return
            if not stat.S_ISREG(mode):
                self.unread_lists.add(source)
                return
            version = IMPLEMENTATION_REPORT_VERSION if implementation else CORPUS_INDEX_VERSION
            saved = read_json(source, report_version=version)
            if implementation and isinstance(saved, dict):
                # These fields may instead be publication URIs. Only a
                # local absolute path gives us an unambiguous destination.
                for field in ("conformance_report", "publication"):
                    ref = saved.get(field)
                    uri = ref.get("uri") if isinstance(ref, dict) else None
                    if usable_path_text(uri) and Path(uri).is_absolute():
                        self.files.add(Path(uri))
                saved = saved.get("corpus")
            manifest = saved.get("manifest") if isinstance(saved, dict) else None
            if not isinstance(manifest, list) or not manifest:
                self.unread_lists.add(source)
                return
            for item in manifest:
                name = item.get("path") if isinstance(item, dict) else None
                if not usable_path_text(name) or Path(name).name in ("", ".."):
                    self.unread_lists.add(source)
                    continue
                checksum = item.get("sha256")
                if not isinstance(checksum, str) or not SHA256_HEX_RE.fullmatch(checksum):
                    self.unread_lists.add(source)
                # A recorded path can outlive the case that selected it.
                # Do not read the artifact or require it still to exist.
                member = seams.ROOT / name
                if os.path.isdir(member):
                    self.unread_lists.add(source)
                elif not (rebuilding and destination_key(member) == destination_key(source)):
                    # A damaged index may list itself. Only this obsolete
                    # entry is exempt, never a current case or an alias.
                    self.files.add(member)
            counts = saved if implementation else saved.get("summary")
            count = counts.get("artifact_count") if isinstance(counts, dict) else None
            if (type(count) is not int or count != len(manifest)
                    or not digest_descriptors_match(saved.get("digest"), digest_descriptor(manifest))):
                self.unread_lists.add(source)
        except (OSError, ValueError, RecursionError):
            self.unread_lists.add(source)

    def add_manifest(self, path: Path, digest: dict[str, Any] | None = None) -> None:
        if os.path.isdir(path):
            # A directory such as "." cannot be an artifact list. Its
            # parent may contain unrelated submissions and report folders.
            self.unread_directories.add(path)
            return
        self.files.add(path)
        try:
            # No member reads here. Even a missing first member and all
            # subsequent members must be reserved. The loader still verifies
            # each file in order, with its usual size and symlink restrictions.
            for entry in seams.request_binding_support().manifest_entries(
                    path, digest, read=lambda p: _inputs.strict_read(p, seams.request_binding_support())):
                self.files.add(path.parent / entry["path"])
        except (OSError, ValueError, TypeError):
            # A malformed list or digest mismatch hides the remaining names.
            self.unread_directories.add(path.parent)

    def add_case(self, case: dict[str, Any]) -> None:
        # Reserve all declared files, but only selected references can make
        # the input list incomplete. Unused extensions need not be paths.
        artifacts = case_artifacts(case)
        self.files.update(seams.ROOT / value for value in artifacts.values() if usable_path_text(value))
        paths, failures = check_referenced_paths(case, for_output=True)
        self.files.update(paths)
        # The fixture reader also selects these slots without an explicit check.
        for name in ("admission_request", "admission_receipt", "post_execution_receipt", "a2a_metadata"):
            if name in artifacts and not case_file_name(artifacts[name]):
                failures.append(f"artifacts.{name}")
        if "sut_inputs" in case:
            selected = case["sut_inputs"]
            if not isinstance(selected, list) or not selected:
                failures.append("sut_inputs")
            else:
                for index, item in enumerate(selected):
                    name = item.get("artifact") if isinstance(item, dict) else None
                    if (not isinstance(name, str) or not name
                            or not case_file_name(artifacts.get(name))):
                        failures.append(f"sut_inputs[{index}].artifact")
        if "request_binding" in case:
            if usable_path_text(artifacts.get("request_binding_manifest")):
                self.add_manifest(resolve_artifact_path(case, "request_binding_manifest"))
            else:
                failures.append("artifacts.request_binding_manifest")
        if failures:
            self.unidentified_case_inputs.append(f"{case.get('case_id')!r} {failures[0]}")

    def recorded_submission(self, report: Path) -> tuple[Path, Any] | None:
        """Reserve the saved local name without opening a path supplied by a report."""
        try:
            data = read_json(report, report_version=CONFORMANCE_REPORT_VERSION) if report.is_file() else None
        except (OSError, ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            self.unread_lists.add(report)
            return None
        if "sut_results" not in data:
            return None  # A reference run has no submission.
        ref = data["sut_results"]
        name = ref.get("path") if isinstance(ref, dict) else None
        if not usable_path_text(name) or Path(name).name in ("", ".."):
            self.unread_lists.add(report)
            return None
        original = seams.ROOT / name
        self.files.add(original)
        return original, ref.get("digest")

    def add_submission(self, path: Path, declarations: list[dict[str, Any]], *,
                       recorded: tuple[Path, Any] | None = None) -> None:
        # Resolve only the submission supplied on the command line. A copy
        # may point to different physical files under the same relative names.
        root = path.parent.resolve()
        try:
            sut = read_json(path)
        except (OSError, ValueError, RecursionError):
            sut = None
        if not isinstance(sut, dict):
            self.unread_directories.add(root)
            if recorded is not None:
                self.unread_directories.add(recorded[0].parent)
            return
        members = ReportInputs()
        members.collect_submission_members(path, sut, declarations)
        self.files.update(members.files)
        self.unread_directories.update(members.unread_directories)
        self.unread_lists.update(members.unread_lists)
        if recorded is None:
            return
        original, digest = recorded
        if not digest_descriptors_match(digest, digest_descriptor(sut)):
            # Even a list edited in place may have dropped original members.
            self.unread_directories.add(original.parent)
        elif root != original.parent:
            # Rebase declared names, not the physical targets in this copy.
            for names, destination in ((members.files, self.files),
                                       (members.unread_directories, self.unread_directories)):
                for member in names:
                    if member.is_relative_to(root):
                        destination.add(original.parent / member.relative_to(root))

    def reserve_receipt(self, root: Path, ref: Any) -> None:
        """Protect local names even when the receipt cannot be scored."""
        located = False
        if isinstance(ref, dict):
            # Either field can survive damage to the other. This never
            # selects a substitute file for scoring.
            for field in ("local_path", "uri"):
                if field not in ref:
                    continue
                relative, _ = submitted_relative_path({field: ref[field]}, field)
                if relative is None or not relative.parts:
                    continue
                path = root / relative
                self.files.add(path)
                if os.path.isdir(path):
                    continue
                # A publication identifier alone need not name a file.
                # Keep literal URI filenames usable where they exist.
                if field == "uri" and re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", ref[field]):
                    try:
                        info = path.stat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(info.st_mode) or not info.st_size:
                        continue
                located = True
        if not located:
            self.unread_directories.add(root)

    def collect_submission_members(self, path: Path, sut: dict[str, Any],
                                   declarations: list[dict[str, Any]]) -> None:
        root = path.parent.resolve()
        rows = sut.get("results")
        if not isinstance(rows, list) or not rows:
            # A missing or scalar list names no members. A nonempty
            # object can still contain every reference under case IDs.
            self.unread_lists.add(path)
            if isinstance(rows, dict) and rows:
                self.unread_directories.add(root)
            return
        # A damaged row may have lost a whole reference. Use the corpus
        # only to detect missing names, never to guess a submitted path.
        required: dict[str, set[str]] = {}
        purchases: set[str] = set()
        for case in declarations:
            key = case.get("case_id")
            if isinstance(key, str) and key:
                required.setdefault(key, set()).update(generated_receipt_names(case))
                if "request_binding" in case:
                    purchases.add(key)
        for row in rows:
            if not isinstance(row, dict):
                self.unread_lists.add(path)
                if isinstance(row, list) and row:
                    self.unread_directories.add(root)
                continue
            key = row.get("case_id")
            case_id = key if isinstance(key, str) else ""
            generated = row.get("generated_artifacts")
            if isinstance(generated, dict):
                for ref in generated.values():
                    self.reserve_receipt(root, ref)
                if (generated.keys() - GENERATED_ARTIFACT_NAMES or case_id not in required
                        or not required[case_id].issubset(generated)):
                    self.unread_directories.add(root)
            elif ("generated_artifacts" in row or row.get("artifact_mode") == SUT_ARTIFACT_MODE_GENERATED
                  or sut.get("artifact_mode") == SUT_ARTIFACT_MODE_GENERATED):
                self.unread_directories.add(root)
            if "request_binding_artifacts" in row or case_id in purchases:
                ref = row.get("request_binding_artifacts")
                if case_id not in purchases:
                    # Preserve the declared attachment and its directory,
                    # without opening a list that no case asks us to inspect.
                    self.reserve_receipt(root, ref)
                    self.unread_directories.add(root)
                    continue
                if not isinstance(ref, dict):
                    self.unread_directories.add(root)
                    continue
                manifest, _ = resolve_sut_generated_artifact_path(
                    ref, path, "request_binding_artifacts", reject_symlinks=True, require_file=False)
                if manifest is None:
                    self.unread_directories.add(root)
                elif manifest != root and os.path.isdir(manifest):
                    # The named manifest was replaced by a directory. Its
                    # original members could still be beside it.
                    self.unread_directories.add(manifest.parent)
                else:
                    self.add_manifest(manifest, ref.get("digest"))


def destination_key(path: Path) -> Path:
    """Also compare prospective names, for which samefile cannot be used."""
    # Non-strict realpath keeps the unresolved suffix of a dangling link
    # and handles cycles consistently, including on Python 3.11.
    return _path_key(Path(os.path.realpath(path)))


def _path_key(resolved: Path) -> Path:
    if sys.platform == "darwin":
        # The default macOS volume ignores case and canonical Unicode differences.
        return Path(unicodedata.normalize("NFD", str(resolved)).casefold())
    return resolved


def _identity(path: Path, *, follow: bool = True) -> tuple[int, int] | None:
    try:
        info = path.stat() if follow else path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


class _Destination:
    """Pin the nearest existing directory and the leaf, including absence."""

    def __init__(self, path: Path) -> None:
        self.key = destination_key(path)
        self.parent = path.parent
        while (identity := _identity(self.parent)) is None:
            if self.parent == self.parent.parent:
                raise FileNotFoundError(self.parent)
            self.parent = self.parent.parent
        self.parent_id = identity
        self.file_id = _identity(path, follow=False)

    def matches(self, path: Path) -> bool:
        return (destination_key(path) == self.key and not path.is_symlink()
                and _identity(self.parent) == self.parent_id
                and _identity(path, follow=False) == self.file_id)


def destination_conflict(output: Path, other: Path) -> bool:
    return _destination_conflict(output, destination_key(output), other)


def _destination_conflict(output: Path, left: Path, other: Path, right: Path | None = None) -> bool:
    if right is None:
        right = destination_key(other)
    return (left == right or left in right.parents or right in left.parents
            or (output.exists() and os.path.exists(other) and output.samefile(other)))


def replaceable_output(path: Path, version: str) -> bool:
    """Allow an empty reservation or an earlier output of the same kind."""
    if not path.stat().st_size:
        return True
    try:
        previous = read_json(path, report_version=version)
    except (OSError, ValueError, RecursionError):
        return False
    if version == BUNDLE_VERIFICATION_VERSION:
        return not bundle_verification_contract_failures(previous)
    return (isinstance(previous, dict) and previous.get("version") == version
            and previous.get("profile") == PROFILE and isinstance(previous.get("summary"), dict))


def report_path_error(args: argparse.Namespace, *, stopped: bool = False) -> str | None:
    """Check both destinations before writing either one, including hard links."""
    indexing = args.command == "index"
    corpus = Path(args.corpus_root)
    index = corpus / CORPUS_INDEX_FILENAME
    primary = Path(args.out if indexing else args.report)
    primary_version = (CORPUS_INDEX_VERSION if indexing else
                       BUNDLE_VERIFICATION_VERSION if args.command == "verify-bundle" else
                       CONFORMANCE_REPORT_VERSION)
    outputs = [(primary, primary_version)]
    inputs = ReportInputs()
    try:
        checked = {primary: _Destination(primary)}
        rebuilding = indexing and not index.is_symlink() and primary.resolve() == index.resolve()
        if not rebuilding:
            inputs.files.add(index)
        recorded = None
        if args.command == "verify-bundle":
            inputs.files.update((Path(args.conformance_report), Path(args.implementation_report)))
            inputs.add_corpus_manifest(Path(args.implementation_report), implementation=True)
            recorded = inputs.recorded_submission(Path(args.conformance_report))
        elif not indexing and args.implementation_report:
            second = Path(args.implementation_report)
            if not stopped:
                checked[second] = _Destination(second)
                outputs.append((second, IMPLEMENTATION_REPORT_VERSION))
            if _destination_conflict(primary, checked[primary].key, second,
                                     None if stopped else checked[second].key):
                return "Conformance and implementation report destinations conflict."
        declarations: list[dict[str, Any]] = []
        records, rejected = load_corpus_case_records(corpus, declared_cases=declarations)
        inputs.files.update(path for path, _ in records)
        for case in declarations:
            inputs.add_case(case)
        if getattr(args, "sut_results", None):
            submission = Path(args.sut_results)
            inputs.files.add(submission)
            if stopped:
                # Even if the SUT file is missing, never create a diagnostic
                # where a member of the unread submission could belong.
                inputs.unread_directories.add(submission.parent)
            else:
                inputs.add_submission(submission, declarations, recorded=recorded)
        elif recorded is not None:
            inputs.unread_directories.add(recorded[0].parent)

        inputs.add_corpus_manifest(index, rebuilding=rebuilding)
        # A dangling JSON symlink can point at a prospective output.
        files, scan_failures = corpus_json_files(corpus)
        if scan_failures:
            inputs.unread_lists.add(corpus)
        inputs.files.update(path for path in files if not rebuilding or path != index)

        corpus_root = destination_key(corpus)
        cases_root = destination_key(corpus / "cases")
        for output, version in outputs:
            if output.is_symlink() or (output.exists() and not output.is_file()):
                return f"report destination must be a regular file: {output}"
            resolved = checked[output].key
            if not rebuilding and (resolved.is_relative_to(corpus_root)
                                   or (resolved.match("*.json") and resolved.parent == cases_root)):
                return f"keep report destinations outside the corpus: {output}"
            if any(resolved.is_relative_to(destination_key(d)) for d in inputs.unread_directories):
                hint = "" if stopped else ". Choose a new output path outside the input directories."
                return f"cannot identify all files in the input directory: {output}{hint}"
            if output.exists() and (rejected or not records or inputs.unread_directories
                                    or inputs.unidentified_case_inputs
                                    or (inputs.unread_lists and not rebuilding)):
                detail = rejected[0] if rejected else "incomplete input list"
                if not rejected and inputs.unidentified_case_inputs:
                    detail += f" for {inputs.unidentified_case_inputs[0]}"
                elif not rejected and inputs.unread_lists:
                    detail += f" in {min(inputs.unread_lists)}"
                return f"cannot identify all inputs, use a new report path: {output} ({detail})"
            for other in inputs.files:
                # An archived name may be inaccessible here. Preserve the name
                # even when directory and same-file probes cannot inspect it.
                if not os.path.isdir(other) and _destination_conflict(output, resolved, other):
                    return f"report destination conflicts with input {other}: {output}"
            if output.exists() and not rebuilding and not stopped and not replaceable_output(output, version):
                return f"existing file is not a {version} output, use a new path: {output}"
        # A stopped comparison reserves the second name but never writes it.
        for output, _ in outputs:
            if not checked[output].matches(output):
                return f"report destination changed during validation: {output}"
        args._report_destinations = checked
    except (OSError, ValueError, RuntimeError) as exc:
        return f"could not check report destinations: {exc}"
    return None


def check_report_paths(args: argparse.Namespace) -> None:
    error = report_path_error(args)
    if error:
        if args.command == "compare":
            raise SystemExit(
                f"Comparison completed. Reports not written. {error}. "
                "Existing files do not contain this comparison. Retry with new paths outside the input directories."
            )
        raise SystemExit(error)


def _require_installed(path: Path, parent: os.stat_result, installed: os.stat_result) -> None:
    """Check the original directory and the entry itself, never a symlink's referent."""
    if not os.path.samestat(parent, path.parent.lstat()) or not os.path.samestat(installed, path.lstat()):
        raise OSError(f"directory or file identity changed: {path}")


def _install_new(source: Path, destination: Path, parent: os.stat_result) -> os.stat_result:
    # Capture the source before linking. A later stat of the destination
    # could already identify a different writer's file.
    original = source.lstat()
    try:
        os.link(source, destination)
        return original
    except FileExistsError:
        raise
    except OSError:
        pass
    with source.open("rb") as src:
        installed = None
        try:
            with destination.open("xb") as dst:
                installed = os.fstat(dst.fileno())
                shutil.copyfileobj(src, dst)
                dst.flush()
                if hasattr(os, "fchmod"):
                    os.fchmod(dst.fileno(), stat.S_IMODE(os.fstat(src.fileno()).st_mode))
                else:
                    _require_installed(destination, parent, installed)
                    shutil.copymode(source, destination)
            return installed
        except OSError as failure:
            if installed is not None:
                _rollback(destination, parent, installed, None, failure)
            raise


def link_or_copy_new(source: Path, destination: Path) -> None:
    """Keep no-clobber semantics even on volumes without hard links."""
    _install_new(source, destination, destination.parent.lstat())


class _ReportStage:
    """Track only entries created for one report in its destination directory."""

    def __init__(self, target: Path):
        self.target = target
        self.parent_id = target.parent.lstat()
        self.folder = Path(tempfile.mkdtemp(prefix=".vate-", dir=target.parent))
        self.folder_id = self.folder.lstat()
        self.staged = self.folder / "new"
        self.backup = self.folder / "previous"
        self.staged_id: os.stat_result | None = None
        self.backup_id: os.stat_result | None = None

    def require(self, path: Path, identity: os.stat_result) -> None:
        _require_installed(self.folder, self.parent_id, self.folder_id)
        if not os.path.samestat(identity, path.lstat()):
            raise OSError(f"staging file identity changed: {path}")

    def prepare(self, data: dict[str, Any], *, replace: bool) -> None:
        payload = _json_payload(data)
        _require_installed(self.folder, self.parent_id, self.folder_id)
        with self.staged.open("x", encoding="utf-8") as stream:
            self.staged_id = os.fstat(stream.fileno())
            stream.write(payload)
        self.require(self.staged, self.staged_id)
        if replace:
            # Honor the existing file's write protection and mode.
            mode = self.target.lstat().st_mode
            if not stat.S_ISREG(mode) or not mode & 0o222 or not os.access(self.target, os.W_OK):
                raise PermissionError(f"cannot replace report: {self.target}")
            self.staged.chmod(mode & 0o777)
            self.backup_id = _install_new(self.target, self.backup, self.folder_id)
            self.require(self.backup, self.backup_id)

    def install(self) -> os.stat_result:
        if self.backup_id is not None:
            self.require(self.backup, self.backup_id)
        self.require(self.staged, self.staged_id)
        if self.backup_id is None:
            return _install_new(self.staged, self.target, self.parent_id)
        os.replace(self.staged, self.target)
        return self.staged_id

    def cleanup(self) -> None:
        for path, identity in ((self.staged, self.staged_id), (self.backup, self.backup_id)):
            if identity is not None:
                try:
                    self.require(path, identity)
                    path.unlink()
                except OSError:
                    pass
        try:
            _require_installed(self.folder, self.parent_id, self.folder_id)
            self.folder.rmdir()  # Leave unexpected entries untouched.
        except OSError:
            pass


def _rollback(target: Path, parent: os.stat_result, installed: os.stat_result,
              stage: _ReportStage | None, failure: OSError) -> None:
    try:
        _require_installed(target, parent, installed)
        if stage is None or stage.backup_id is None:
            target.unlink()
        else:
            stage.require(stage.backup, stage.backup_id)
            os.replace(stage.backup, target)
    except OSError as error:
        location = (f"check the original backup location: {stage.backup}"
                    if stage is not None and stage.backup_id is not None else f"check {target}")
        raise OSError(f"{failure}. Stopped rollback of {target} ({error}), {location}") from error


def publish_reports(
    outputs: list[tuple[Path, dict[str, Any]]], *, exclusive: bool = False,
    checked: dict[Path, _Destination] | None = None,
) -> None:
    """Stage every file before publication and undo earlier writes on a local I/O error.

    Each replacement is local to its destination filesystem. A pair of files
    cannot be replaced atomically across a process crash or concurrent writers.
    """
    if checked is None:
        checked = {path: _Destination(path) for path, _ in outputs}
    prepared: list[_ReportStage] = []
    installed: list[tuple[_ReportStage, os.stat_result]] = []
    retained: set[_ReportStage] = set()
    try:
        for path, data in outputs:
            target = path.parent.resolve() / path.name
            destination = checked.get(path)
            if destination is None or _path_key(target) != destination.key or not destination.matches(path):
                raise OSError(f"report destination changed before publication: {path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            stage = _ReportStage(target)
            prepared.append(stage)
            stage.prepare(data, replace=not exclusive and destination.file_id is not None)

        for (path, _), stage in zip(outputs, prepared):
            if (not checked[path].matches(path)
                    or not os.path.samestat(stage.parent_id, stage.target.parent.lstat())):
                raise OSError(f"report destination changed during publication: {path}")
            installed.append((stage, stage.install()))
    except OSError as failure:
        # Keep every outstanding backup if a conflict stops rollback.
        retained = {stage for stage, _ in installed if stage.backup_id is not None}
        for stage, identity in reversed(installed):
            _rollback(stage.target, stage.parent_id, identity, stage, failure)
            retained.discard(stage)
        raise
    finally:
        for stage in prepared:
            if stage not in retained:
                stage.cleanup()


def write_reports(
    args: argparse.Namespace, report: dict[str, Any], *, snapshot: _CorpusSnapshot | None = None,
) -> None:
    outputs = [(Path(args.out if args.command == "index" else args.report), report)]
    try:
        if args.command in ("run", "compare") and args.implementation_report:
            implementation = make_implementation_report(args, report, snapshot=snapshot)
            outputs.append((Path(args.implementation_report), implementation))
        publish_reports(outputs, checked=getattr(args, "_report_destinations", None))
    except (OSError, ValueError, RuntimeError) as exc:
        prefix = "Comparison completed. " if args.command == "compare" else ""
        raise SystemExit(f"{prefix}could not write {args.command} output: {exc}") from exc


def write_comparison_diagnostic(args: argparse.Namespace, report: dict[str, Any]) -> None:
    error = report_path_error(args, stopped=True)
    if error is None:
        try:
            publish_reports([(Path(args.report), report)], exclusive=True, checked=args._report_destinations)
            return
        except FileExistsError:
            error = "Existing report preserved."
        except (OSError, RuntimeError) as exc:
            error = f"Could not write diagnostic ({exc})."
    if not args.implementation_report:
        print("Comparison stopped before scoring.", file=sys.stderr)
    print(f"{error} Use a new --report path outside the input directories. Current diagnostic follows.",
          file=sys.stderr)
    print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)


def main() -> int:
    args = parse_args()
    validate_args(args)
    with _inputs.invocation():
        return _main(args)


def _main(args: argparse.Namespace) -> int:
    if args.command == "run":
        check_report_paths(args)
        read_errors: list[str] = []
        with prepared_inputs(Path(args.corpus_root)) as snapshot:
            report = _run_corpus(snapshot, read_errors=read_errors)
        # A stopped run can describe a broken input contract without evaluating
        # a single case. Only a completed evaluation can replace a report pair.
        if snapshot.manifest_failures or read_errors or not report["cases"]:
            if snapshot.manifest_failures:
                problem = "Incomplete corpus manifest."
            elif read_errors:
                problem = "Reference run stopped: input could not be read."
            else:
                problem = "Reference run stopped before evaluating cases."
            print(f"{problem} No implementation report issued.", file=sys.stderr)
            try:
                publish_reports([(Path(args.report), report)], exclusive=True, checked=args._report_destinations)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Could not save run diagnostic ({exc}). Use a fresh --report path.", file=sys.stderr)
                print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)
            return 1
        write_reports(args, report, snapshot=snapshot)
        if report.get("fatal_errors") or report["summary"]["failed"]:
            return 1
        return 0
    if args.command == "index":
        try:
            index = make_corpus_index(Path(args.corpus_root))
        except (OSError, UnicodeDecodeError, ValueError, RuntimeError) as exc:
            print(f"corpus index generation failed: {exc}", file=sys.stderr)
            return 1
        check_report_paths(args)
        write_reports(args, index)
        return 0
    if args.command == "compare":
        with prepared_inputs(Path(args.corpus_root), Path(args.sut_results)) as snapshot:
            report = _compare_sut_results(snapshot, Path(args.sut_results))
        if "sut_results" not in report:
            if args.implementation_report:
                print("Comparison stopped before scoring. --implementation-report was not written. "
                      "Any existing file is from an earlier run.", file=sys.stderr)
            write_comparison_diagnostic(args, report)
            return 1
        check_report_paths(args)
        write_reports(args, report, snapshot=snapshot)
        if report.get("fatal_errors") or report["summary"]["failed"]:
            return 1
        return 0
    if args.command == "verify-bundle":
        check_report_paths(args)
        report = verify_report_bundle(
            Path(args.corpus_root),
            Path(args.conformance_report),
            Path(args.implementation_report),
            Path(args.sut_results) if args.sut_results else None,
        )
        if _inputs.ACTIVE.get().incomplete:
            try:
                publish_reports([(Path(args.report), report)], exclusive=True, checked=args._report_destinations)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Bundle inputs or required fixture basis could not be confirmed. Existing output preserved. Use a new --report path ({exc}).", file=sys.stderr)
                print(json.dumps(report, allow_nan=False, sort_keys=True), file=sys.stderr)
            return 1
        write_reports(args, report)
        if report["summary"]["failed"]:
            return 1
        return 0
    raise RuntimeError(f"unsupported command {args.command}")
