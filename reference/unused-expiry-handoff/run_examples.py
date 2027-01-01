"""Generate six deterministic snapshots and decisions from local SQLite stores."""

from __future__ import annotations

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff.slot_engine import OperatorSlotStore, SlotEngineError
from _vate_unused_expiry_handoff import CONTRACT, RECOVER, RETRY, TRANSFER, assess_unused_expiry_handoff, serialize

START = "2027-01-01T10:00:00Z"
BEFORE = "2027-01-01T10:04:59Z"
END = "2027-01-01T10:05:00Z"
AFTER = "2027-01-01T10:05:00.000001Z"
LATER = "2027-01-01T10:05:05Z"
OFFER = "2027-01-01T10:06:00Z"
LIMIT = "2027-01-01T10:10:00Z"
INTENT = sha256(b'{"copies":100,"document":"catalogue-7","operation":"print"}').hexdigest()


def register(store, name="A1", routes=("api",), **fields):
    terms = dict(permit_expires_at=LIMIT, admission_expires_at=END, intent_digest=INTENT)
    store.record_admission(attempt_id=name, permit_id="permit-" + name, route_ids=list(routes),
                           **{**terms, **fields})


def snapshot(*, high=BEFORE, routes=("api",), peek=None, rollback=False, claim=False,
             finish=None, seal=False, queued=False, exclude=False, hold=False, name="A1"):
    with OperatorSlotStore() as store:
        store.observe_clock(START)
        fields = {}
        if hold:
            fields.update(admission_outcome="attenuate", should_execute=False, require_new_permit=True)
        if queued:
            fields.update(admission_expires_at=LIMIT, ticket_expires_at=END)
        register(store, name, routes, **fields)
        if queued:
            store.enqueue_ticket(name, routes[0], "ticket-" + name, 7)
        if exclude:
            store.close_intake(name, routes[0])
            store.exclude_generation(name, routes[0], 7)
        if seal:
            store.seal_route(name, routes[0])
        if claim:
            store.claim_slot(name, routes[0], BEFORE)
            if finish is not None:
                store.finish_slot(name, returned=finish)
        store.observe_clock(high)
        if rollback:
            try:
                store.observe_clock(START)
            except SlotEngineError as exc:
                if str(exc) != "CLOCK_ROLLBACK":
                    raise
            else:
                raise AssertionError("expected clock rollback")
        return store.export_attempt_snapshot(name, wall_now=peek)


def bundle(*attempts, kind=TRANSFER, now=LATER):
    job = {"job_id": "print-7", "expected_intent_digest": INTENT, "unmanaged_external_route_possible": False}
    transition = {"kind": kind, "evaluated_at": now}
    if kind == RECOVER:
        transition.update(target_attempt_id="A1", target_operator_id="A", dispatch_route_id="api", worker_generation=7)
    else:
        operator = "A" if kind == RETRY else "B"
        name = operator + "3"
        transition["target"] = {
            "attempt_id": name, "operator_id": operator, "permit_id": "permit-" + name,
            "intent_digest": INTENT, "admission_outcome": "allow", "should_execute": True,
            "require_new_permit": False, "permit_expires_at": LIMIT, "admission_expires_at": LIMIT,
            "offer_expires_at": OFFER, "target_clock_monotonic_ok": True, "runtime_key_status": "active",
            "target_persisted_clock_high": now}
    return {"schema_version": CONTRACT, "job": job, "prior_attempts": list(attempts), "transition": transition}


def queued_transfer(*, exclude):
    now = BEFORE if exclude else LATER
    return bundle(snapshot(name="A2", queued=True, routes=("queue_worker",), exclude=exclude,
                           high=BEFORE if exclude else AFTER), now=now)


def examples():
    for name, case in (
        ("post-expiry-unused-fenced-retry", bundle(snapshot(high=AFTER), kind=RETRY)),
        ("inclusive-boundary-still-active-block", bundle(snapshot(high=END), kind=RETRY)),
        ("slot-claimed-in-progress-past-expiry-block", bundle(snapshot(high=AFTER, claim=True), kind=RETRY)),
        ("same-operator-open-intake-recovery", bundle(snapshot(), kind=RECOVER, now=BEFORE)),
        ("cross-operator-queued-generation-fenced-transfer", queued_transfer(exclude=True)),
        ("cross-operator-post-expiry-fenced-transfer", queued_transfer(exclude=False)),
    ):
        yield name, {"input": case, "assessment": assess_unused_expiry_handoff(case)}


def fixed_files(directory, files, *, write=False):
    if write:
        directory.mkdir(parents=True, exist_ok=True)
        if any(directory.iterdir()):
            raise ValueError("expected an empty output directory")
    elif {p.name for p in directory.iterdir()} != files.keys():
        raise ValueError(f"unexpected file set in {directory.name}")
    for name, value in files.items():
        path = directory / name
        if write:
            with path.open("xb") as out:
                out.write(serialize(value))
        elif path.is_symlink() or not path.is_file() or path.read_bytes() != serialize(value):
            raise ValueError(f"fixed file differs: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path, metavar="DIR")
    args = parser.parse_args()
    files = {name + ".json": sample for name, sample in examples()}
    try:
        fixed_files(args.output or HERE / "examples", files, write=bool(args.output))
    except (ValueError, OSError) as exc:
        parser.exit(1, f"example check failed: {exc}\n")
    for name, sample in files.items():
        print(name, sample["assessment"]["decision"], sep=" | ")
    print(f"{len(files)} examples {'matched' if args.check else 'written'}")


if __name__ == "__main__":
    main()
