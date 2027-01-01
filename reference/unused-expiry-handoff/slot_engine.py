"""One operator clock and one single-use execution slot per registered attempt."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
# Mount the reader as a private package. Python caches its siblings under qualified names.
if "_vate_unused_expiry_handoff" not in sys.modules:
    _spec = spec_from_file_location("_vate_unused_expiry_handoff", HERE / "unused_expiry_handoff.py",
                                    submodule_search_locations=[str(HERE)])
    _reader = module_from_spec(_spec)
    _spec.loader.exec_module(_reader)
    sys.modules.setdefault(_spec.name, _reader)

from _vate_unused_expiry_handoff import deadline, executable, generation, identifier, instant, validate_attempt

ClockSource = str | Callable[[], str]


def _read_time(source: ClockSource) -> str:
    return source() if callable(source) else source


class SlotEngineError(ValueError):
    """A rejected store operation. The clock may still have advanced."""


def check(condition, reason):
    if not condition:
        raise SlotEngineError(reason)


class OperatorSlotStore:
    """Use a separate connection per worker. A database belongs to one operator."""

    def __init__(self, path=":memory:", *, operator_id="A"):
        self.operator_id = identifier(operator_id)
        self.db = sqlite3.connect(path, isolation_level=None)
        try:
            with self._transaction():
                self.db.execute("""CREATE TABLE IF NOT EXISTS clock (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    operator TEXT NOT NULL, high TEXT, fault INTEGER NOT NULL)""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS attempts (
                    id TEXT PRIMARY KEY NOT NULL, evidence TEXT NOT NULL)""")
                self.db.execute("INSERT OR IGNORE INTO clock VALUES(1, ?, NULL, 0)", (operator_id,))
                owner, = self.db.execute("SELECT operator FROM clock").fetchone()
                check(owner == operator_id, "WRONG_OPERATOR")
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.db.close()

    @contextmanager
    def _transaction(self, *, write=True):
        self.db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def _clock(self, wall_now: ClockSource | None = None):
        high, fault = self.db.execute("SELECT high, fault FROM clock WHERE singleton=1").fetchone()
        check(high is not None, "CLOCK_NOT_INITIALIZED")
        observation = {"persisted_clock_high": high, "clock_monotonic_ok": not fault,
                       "clock_write_committed": wall_now is None}
        if wall_now is not None:
            wall_now = _read_time(wall_now)
            observed = instant(wall_now)
            observation.update(peeked_at=wall_now, clock_monotonic_ok=not fault and observed >= instant(high))
        return observation

    def _advance(self, now):
        current = instant(now)
        high, fault = self.db.execute("SELECT high, fault FROM clock WHERE singleton=1").fetchone()
        if fault or (high is not None and current < instant(high)):
            self.db.execute("UPDATE clock SET fault=1")
            return False
        self.db.execute("UPDATE clock SET high=?", (now,))
        return True

    def observe_clock(self, now: ClockSource):
        with self._transaction():
            ok = self._advance(_read_time(now))
            result = self._clock()
        check(ok, "CLOCK_ROLLBACK")
        return result

    def read_only_peek(self, wall_now: ClockSource):
        check(wall_now is not None, "WALL_TIME_REQUIRED")
        with self._transaction(write=False):
            return self._clock(wall_now)

    def _load(self, attempt_id):
        row = self.db.execute("SELECT evidence FROM attempts WHERE id=?", (identifier(attempt_id),)).fetchone()
        check(row is not None, "UNKNOWN_ATTEMPT")
        return json.loads(row[0])

    def _save(self, attempt):
        self.db.execute("UPDATE attempts SET evidence=? WHERE id=?",
                        (json.dumps(attempt, allow_nan=False), attempt["attempt_id"]))

    def record_admission(self, *, attempt_id, permit_id, intent_digest, permit_expires_at,
                         admission_expires_at, route_ids, ticket_expires_at=None,
                         admission_status="issued", admission_outcome="allow", should_execute=True,
                         require_new_permit=False, runtime_key_status="active"):
        check(type(route_ids) is list and route_ids, "ROUTES_REQUIRED")
        routes = [{"route_id": name, "route_sealed": False, "intake_closed": False,
                   "late_admission_blocked": False, "excluded_generations": [],
                   "governed_by_slot_clock": True} for name in route_ids]
        attempt = {"attempt_id": attempt_id, "operator_id": self.operator_id, "permit_id": permit_id,
                   "intent_digest": intent_digest, "permit_expires_at": permit_expires_at,
                   "admission_expires_at": admission_expires_at, "admission_status": admission_status,
                   "admission_outcome": admission_outcome, "should_execute": should_execute,
                   "require_new_permit": require_new_permit, "runtime_key_status": runtime_key_status,
                   "slot_snapshot": {"slot_state": "unclaimed"}, "routes": routes, "queue_entries": [],
                   "known_issued_ticket_ids": [], "accounted_ticket_ids": []}
        if ticket_expires_at is not None:
            attempt["ticket_expires_at"] = ticket_expires_at
        with self._transaction():
            validate_attempt({**attempt, "slot_snapshot": {**attempt["slot_snapshot"], **self._clock()}})
            check((admission_status == "issued") == (admission_outcome != "unknown"), "INVALID_ADMISSION")
            check(not self.db.execute("SELECT 1 FROM attempts WHERE id=?", (attempt_id,)).fetchone(),
                  "ATTEMPT_ALREADY_REGISTERED")
            self.db.execute("INSERT INTO attempts VALUES(?, ?)", (attempt_id, json.dumps(attempt)))

    @staticmethod
    def _route(attempt, route_id):
        check(attempt["slot_snapshot"]["slot_state"] == "unclaimed", "ALREADY_ACCEPTED")
        for route in attempt["routes"]:
            if route["route_id"] == route_id:
                return route
        raise SlotEngineError("UNKNOWN_ROUTE")

    @contextmanager
    def _edit_route(self, attempt_id, route_id):
        with self._transaction():
            attempt = self._load(attempt_id)
            yield attempt, self._route(attempt, route_id)
            self._save(attempt)

    def enqueue_ticket(self, attempt_id, route_id, ticket_id, worker_generation):
        with self._edit_route(attempt_id, route_id) as (attempt, route):
            check(executable(attempt), "ADMISSION_NOT_EXECUTABLE")
            check(not route["intake_closed"] and not route["route_sealed"], "INTAKE_CLOSED")
            check(generation(worker_generation) not in route["excluded_generations"], "GENERATION_EXCLUDED")
            check(identifier(ticket_id) not in attempt["known_issued_ticket_ids"], "DUPLICATE_TICKET")
            attempt["queue_entries"].append({"ticket_id": ticket_id, "worker_generation": worker_generation,
                                             "route_id": route_id, "accepted": False})
            attempt["known_issued_ticket_ids"].append(ticket_id)
            attempt["accounted_ticket_ids"].append(ticket_id)

    def seal_route(self, attempt_id, route_id):
        with self._edit_route(attempt_id, route_id) as (_, route):
            route.update(route_sealed=True, intake_closed=True, late_admission_blocked=True)

    def close_intake(self, attempt_id, route_id):
        with self._edit_route(attempt_id, route_id) as (_, route):
            route["intake_closed"] = True

    def exclude_generation(self, attempt_id, route_id, worker_generation):
        with self._edit_route(attempt_id, route_id) as (_, route):
            excluded = route["excluded_generations"]
            if generation(worker_generation) not in excluded:
                excluded.append(worker_generation)

    def claim_slot(self, attempt_id, route_id, now: ClockSource, *, worker_generation=0, ticket_id=None):
        """Sample the operator clock under the write lock, even for a delayed ticket."""
        with self._transaction():
            attempt = self._load(attempt_id)
            route = self._route(attempt, route_id)
            check(not route["route_sealed"], "ROUTE_SEALED")
            check(generation(worker_generation) not in route["excluded_generations"], "GENERATION_EXCLUDED")
            check(executable(attempt), "ADMISSION_NOT_EXECUTABLE")
            check(attempt["runtime_key_status"] == "active", "KEY_NOT_ACTIVE")
            if ticket_id is None:
                check(not route["intake_closed"], "INTAKE_CLOSED")
            else:
                ticket = next((q for q in attempt["queue_entries"] if q["ticket_id"] == ticket_id
                               and q["route_id"] == route_id and q["worker_generation"] == worker_generation), None)
                check(ticket is not None, "TICKET_MISMATCH")
            now = _read_time(now)
            ok = self._advance(now)
            valid = instant(now) <= instant(deadline(attempt))
            if ok and valid:
                attempt["slot_snapshot"].update(slot_state="claimed_in_progress", claimed_at=now)
                if ticket_id is not None:
                    ticket["accepted"] = True
                self._save(attempt)
        check(ok, "CLOCK_ROLLBACK")
        check(valid, "AUTHORITY_EXPIRED")

    def finish_slot(self, attempt_id, returned: bool):
        check(type(returned) is bool, "INVALID_COMPLETION")
        with self._transaction():
            attempt = self._load(attempt_id)
            slot = attempt["slot_snapshot"]
            check(slot["slot_state"] == "claimed_in_progress", "SLOT_NOT_IN_PROGRESS")
            slot["slot_state"] = "completed_executed" if returned else "outcome_unknown"
            self._save(attempt)

    def export_attempt_snapshot(self, attempt_id, *, wall_now: ClockSource | None = None):
        """Read slot, route and clock facts in a single SQLite snapshot."""
        with self._transaction(write=False):
            attempt = self._load(attempt_id)
            attempt["slot_snapshot"].update(self._clock(wall_now))
            return attempt
