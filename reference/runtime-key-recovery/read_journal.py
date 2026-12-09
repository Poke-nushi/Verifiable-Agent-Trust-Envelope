"""Recheck a transferred recovery journal against the receiver's retained inputs."""
import argparse
from pathlib import Path
import sys

from recovery import Trust, decode, encode, read_journal
from contract import VerificationUnavailable, safe_read


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("journal", type=Path)
    parser.add_argument("--selection", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--earlier-checkpoint", type=Path)
    args = parser.parse_args()
    try:
        trust = Trust(safe_read(args.selection))
        pin = decode(safe_read(args.checkpoint))
        earlier = decode(safe_read(args.earlier_checkpoint)) if args.earlier_checkpoint else None
        result = read_journal(args.journal, trust, pin, earlier=earlier)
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
