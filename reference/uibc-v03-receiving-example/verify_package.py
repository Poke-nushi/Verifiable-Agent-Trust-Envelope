"""Check the distributed files against the local raw-byte manifest."""
import hashlib
import json
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent


def verify_native_source():
    """Check the bundled UIBC files and identify the exact source used for a run."""
    raw = (ROOT / "SOURCE.json").read_bytes()
    source = json.loads(raw)
    file_commits = {}
    for row in source["files"]:
        data = (ROOT / "source" / row["path"]).read_bytes()
        if len(data) != row["bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"upstream source changed: {row['path']}")
        if "commit" in row:
            file_commits[row["path"]] = row["commit"]
    return {
        "repository": source["repository"],
        "base_commit": source["commit"],
        "file_commits": file_commits,
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
    }


def main():
    manifest = json.loads((ROOT / "PACKAGE-MANIFEST.json").read_text(encoding="utf-8"))
    seen = set()
    for row in manifest["files"]:
        relative = PurePosixPath(row["path"])
        if (relative.is_absolute() or ".." in relative.parts
                or str(relative) != row["path"] or str(relative) in seen):
            raise ValueError("invalid manifest path")
        seen.add(str(relative))
        path = ROOT.joinpath(*relative.parts)
        if not path.resolve().is_relative_to(ROOT) or path.is_symlink():
            raise ValueError(f"nonlocal file: {relative}")
        data = path.read_bytes()
        if len(data) != row["bytes"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise ValueError(f"file mismatch: {relative}")
    print(f"Package bytes matched: {len(seen)} files")


if __name__ == "__main__":
    main()
