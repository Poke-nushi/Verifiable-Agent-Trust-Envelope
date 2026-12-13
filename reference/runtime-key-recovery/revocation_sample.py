"""Locate the sibling status-migration sample for standalone recovery tools."""
from pathlib import Path
import sys


def add_sample_path():
    path = str(Path(__file__).resolve().parents[1] / "post-admission-revocation-sample" / "sample")
    if path not in sys.path:
        sys.path.insert(0, path)
