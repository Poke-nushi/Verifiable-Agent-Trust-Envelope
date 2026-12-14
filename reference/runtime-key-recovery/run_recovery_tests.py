"""Run recovery tests once and require the independent readers to participate."""
import argparse
import os
from pathlib import Path
import unittest


class RecoveryResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed_classes = set()

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed_classes.add((type(test).__module__, type(test).__name__))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay-only", action="store_true", help="run only the independent replay tests")
    args = parser.parse_args()
    required = {"test_status_replay": "StatusReplayTests"}
    if os.environ.get("VATE_SAMPLE_ML_DSA_65") == "required":
        required["test_ml_dsa_replay"] = "ApprovalReplayTests"

    pattern = "test_*replay.py" if args.replay_only else "test_*.py"
    suite = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent), pattern)
    result = unittest.TextTestRunner(verbosity=2, resultclass=RecoveryResult).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    # Other recovery tests include controls that run only without ML-DSA-65.
    for module, name in required.items():
        if (module, name) not in result.passed_classes or any(module in case.id() for case, _ in result.skipped):
            raise SystemExit(f"Expected {module}.{name} to run and no skips in {module}")


if __name__ == "__main__":
    main()
