"""Recheck a transferred recovery journal against the receiver's retained inputs."""
import argparse
from pathlib import Path
import sys

from recovery import Trust, decode, encode, read_journal
from contract import VerificationUnavailable, need, safe_read
from read_evidence import reader_io
from read_migration_evidence import ReaderUnsupported


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--earlier-checkpoint", type=Path)
    parser.add_argument("--migration-export", type=Path,
                        help="compare the original revoked notice with the signed replacement approval")
    args = parser.parse_args()
    try:
        with reader_io():
            trust = Trust(safe_read(args.selection))
            pin = decode(safe_read(args.checkpoint))
            earlier = None
            if args.earlier_checkpoint is not None:
                earlier = decode(safe_read(args.earlier_checkpoint))
                # None is reserved for callers that did not request a prefix check.
                need(isinstance(earlier, dict), "invalid earlier receiver checkpoint")
            result = read_journal(args.journal, trust, pin, earlier=earlier, migration_export=args.migration_export)
    except ReaderUnsupported as exc:
        print(encode({"verified": False, "error": "algorithm_unsupported", "algorithm": str(exc)}).decode())
        return 2
    except VerificationUnavailable as exc:
        print(encode({"verified": False, "error": "verification_unavailable", "reason": exc.code}).decode())
        return 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(encode({"verified": False, "error": "invalid_input_or_history", "detail": str(exc)}).decode())
        return 1
    print(encode(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
