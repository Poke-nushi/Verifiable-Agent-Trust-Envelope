"""One live, in-memory report desk. The trusted application controls sessions and rights."""

from __future__ import annotations

from dataclasses import dataclass
from threading import Lock

import request_binding as b
from folder_sharing import assess, instant, names, selected


@dataclass(frozen=True)
class _Proposal:
    request: bytes
    report: bytes
    generation: int
    context: bytes
    prepare: bool
    actions: tuple[tuple[str, str], ...]


class Distribution:
    """One application-selected request. Only this desk can change its draft and inboxes."""

    def __init__(self, request: bytes, report: bytes, *, target: dict):
        # A UTF-8 report can triple in size in the saved ASCII JSON packet.
        # Reserve room for the full desk history before accepting any work.
        b.need(type(request) is bytes and len(request) <= 4096
               and type(report) is bytes and len(report) <= 512 * 1024, "DESK_INPUT_LIMIT")
        self._lock = Lock()
        self._target = b.decode(b.encode(target))
        self._task = selected(request, report, self._target)
        b.need(self._target["routes"] == ["desk"], "WRONG_DESK")
        # At most two commits per recipient. Allow 4 KiB of metadata per
        # commit plus the names from the bounded request in the audit export.
        b.need(len(self._task["recipients"]) <= 128, "DESK_INPUT_LIMIT")
        self._request, self._report = request, report
        self._clock = self._task["issued_at"]
        self._people = set(self._task["recipients"])
        self._generation = 0
        self._session = None
        self._records = {}
        self._plans = {}
        self._active = True
        self._inherited = set()
        self._withdrawn = set()
        self._suspended = set()
        self._hidden = set()
        self._hide_batch = False
        self._draft = None
        self._releases = []

    # Controller operations. Worker calls receive only their own session handle.
    def assign(self, actor, *, until):
        with self._lock:
            b.text(actor)
            b.need(len(actor) <= 128, "DESK_INPUT_LIMIT")
            b.encode(actor)  # Reject invalid Unicode before retiring the current worker.
            b.need(instant(self._clock) <= instant(until), "INVALID_ASSIGNMENT")
            self._generation += 1
            self._session = object()
            self._assignment = {"actor": actor, "generation": self._generation,
                                "since": self._clock, "until": until}
            self._read_allowed = False
            self._rights = {"prepare": False, "grant": [], "notify": [],
                            "exclusive": False, "atomic": False}
            self._plans.clear()
            return self._session

    def _team(self, group):
        b.need(type(group) in (list, tuple, set, frozenset), "EXPECTED_TEAM")
        values = list(group)
        b.need(names(values) <= self._people, "OUTSIDE_TEAM")
        return sorted(values)

    def set_rights(self, *, read=False, prepare=False, grant=(), notify=(),
                   exclusive=False, atomic=False):
        with self._lock:
            b.need(self._session is not None, "NO_ASSIGNMENT")
            b.need(all(type(f) is bool for f in (read, prepare, exclusive, atomic)), "EXPECTED_BOOLEAN")
            self._rights = {"prepare": prepare, "grant": self._team(grant),
                            "notify": self._team(notify), "exclusive": exclusive, "atomic": atomic}
            self._read_allowed = read

    def update(self, *, at=None, revoke=False, inherited=None, withdraw=None, suspended=None,
               hidden=None, hide_batch=None):
        """Change effective access, query visibility or the request. Withdrawal is permanent."""
        with self._lock:
            b.need(type(revoke) is bool and (hide_batch is None or type(hide_batch) is bool),
                   "EXPECTED_BOOLEAN")
            if at is not None:
                b.need(instant(at) >= instant(self._clock), "CLOCK_ROLLBACK")
            if withdraw is not None:
                b.text(withdraw)
                b.need(withdraw in self._granted(), "NO_GRANT")
            if hidden is not None:
                hidden = set(hidden)
                b.need(hidden <= {(p, k) for p in self._people for k in ("grant", "notice")},
                       "INVALID_HISTORY_MASK")
            if inherited is not None:
                inherited = set(self._team(inherited))
            if suspended is not None:
                suspended = set(self._team(suspended))
                b.need(suspended <= self._granted(), "NO_GRANT")
            self._clock = at or self._clock
            self._active = self._active and not revoke
            if inherited is not None:
                self._inherited = inherited
            if suspended is not None:
                self._suspended = suspended
            if withdraw is not None:
                self._withdrawn.add(withdraw)
            if hidden is not None:
                self._hidden = hidden
            if hide_batch is not None:
                self._hide_batch = hide_batch

    def _granted(self):
        return {p for entry in self._releases for p in entry["grants"]}

    def _notified(self):
        return {p for entry in self._releases for p in entry["inbox"]}

    def _viewers(self):
        return ((self._granted() - self._withdrawn) | self._inherited) - self._suspended

    def _require_read(self, session):
        b.need(session is not None and session is self._session
               and instant(self._clock) <= instant(self._assignment["until"]), "RETIRED_WORKER")
        b.need(self._read_allowed, "RECORD_USE_DENIED")

    def _observe(self):
        grants, inbox = self._granted(), self._notified()
        queries = []
        for kind in ("grant", "notice"):
            checked = sorted(p for p in self._people if (p, kind) not in self._hidden)
            if kind == "grant":
                rows = {p: "withdrawn" if p in self._withdrawn else "applied"
                        for p in checked if p in grants}
            else:
                rows = {p: "sent" for p in checked if p in inbox}
            queries.append({"kind": kind, "route": "desk", "checked": checked, "rows": rows})

        batch = None
        if self._task["mode"] == "together" and self._releases and not self._hide_batch:
            batch = {k: self._releases[0][k] for k in ("at", "grants", "inbox")}
        row = {"source": self._task["source"], "principal": self._task["principal"],
               "request_ref": b.reference(self._request), "report_ref": b.reference(self._report),
               "assignment": self._assignment, "observed_at": self._clock, "active": self._active,
               "draft_ref": b.reference(self._draft) if self._draft is not None else None,
               "viewers": sorted(self._viewers()), "rights": self._rights,
               "queries": queries, "batch": batch}
        return b.encode(row)

    def _capture(self):
        raw = self._observe()
        # The host pins what it received from this desk, before handing any bytes to a worker.
        context = {"target": self._target, "assignment": self._assignment,
                   "observation_ref": b.reference(raw), "received_at": self._clock,
                   "cutoff": self._clock}
        bundle = {"request": self._request.decode(), "report": self._report.decode(),
                  "observation": raw.decode()}
        return b.encode(context), b.encode(bundle)

    def review(self, session):
        """Retain the originals. No live proposal has been adopted yet."""
        with self._lock:
            self._require_read(session)
            context, bundle = self._capture()
            result = assess(b.decode(bundle), context=b.decode(context))
            record = object()
            self._records[record] = (context, bundle, b.encode(result))
            return record, result

    def materials(self, session, record):
        """The current read grant covers the authorized archive for this one job."""
        with self._lock:
            self._require_read(session)
            b.need(type(record) is object and record in self._records, "UNKNOWN_RECORD")
            return self._records[record][:2]

    def delivery_records(self, session, *, recipients):
        """Release selected historical effects, subject to this job's current read grant.

        The acquiring application pins these bytes. They report desk effects;
        they do not assert that a separate authority approved those effects.
        """
        with self._lock:
            self._require_read(session)
            people = self._team(recipients)
            b.need(people, "NO_RECIPIENTS")
            checked = {kind: [p for p in people if (p, kind) not in self._hidden]
                       for kind in ("grant", "notice")}
            if self._task["mode"] == "together" and self._hide_batch:
                # Report no batch coverage both before and after publication.
                # Changing the checked lists on commit would reveal the release.
                checked = {"grant": [], "notice": []}
            events = []
            for entry in self._releases:
                grants = [p for p in entry["grants"] if p in checked["grant"]]
                inbox = [p for p in entry["inbox"] if p in checked["notice"]]
                if grants or inbox:
                    events.append({"at": entry["at"], "actor": entry["actor"],
                                   "grants": grants, "inbox": inbox})
            return b.encode({**{k: self._target[k] for k in
                                ("request_ref", "report_ref", "source", "principal")},
                             "observed_at": self._clock, "checked": checked, "events": events})

    def adopt(self, session, record):
        """Choose the entire reviewed proposal by local identity, never by an edited result."""
        with self._lock:
            self._require_read(session)
            b.need(type(record) is object and record in self._records, "UNKNOWN_RECORD")
            saved, _, decision = self._records[record]
            context = b.decode(saved)
            b.need(context["assignment"] == self._assignment, "RETIRED_PROPOSAL")
            result = b.decode(decision)
            handle = object()
            self._plans[handle] = _Proposal(self._request, self._report, self._generation, saved,
                                            result["prepare"], tuple(result["actions"].items()))
            return handle

    def _permitted(self, proposal, current):
        """Check desk facts independently even if the reader proposed an impermissible step."""
        rights = self._rights
        prepare = (proposal.prepare and current["prepare"] and rights["prepare"]
                   and self._draft is None)
        mode = self._task["mode"]
        if mode == "prepare" or not rights["exclusive"] or (self._draft is None and not prepare):
            return prepare, {}
        grants, inbox, viewers = self._granted(), self._notified(), self._viewers()
        allowed = {}
        for person, step in proposal.actions:
            if (current["actions"].get(person) != step or person not in rights["notify"]
                    or person in inbox or person in self._withdrawn
                    or (person, "grant") in self._hidden or (person, "notice") in self._hidden):
                continue
            if step == "notify" and person in viewers:
                allowed[person] = step
            if (step == "share_and_notify" and person in rights["grant"]
                    and person not in grants and person not in viewers):
                allowed[person] = step
        if mode == "together" and (not rights["atomic"] or self._releases or viewers
                                  or set(allowed) != self._people):
            allowed.clear()
        return prepare, allowed

    def apply(self, session, handle, *, interrupt_after_grant=False):
        """Consume a local adoption once. Recheck and commit under the same desk lock."""
        with self._lock:
            self._require_read(session)
            b.need(type(handle) is object and handle in self._plans, "UNKNOWN_PROPOSAL")
            proposal = self._plans.pop(handle)
            b.need(proposal.generation == self._generation and proposal.request == self._request
                   and proposal.report == self._report, "WRONG_PROPOSAL")
            if not self._active or instant(self._clock) > instant(self._task["expires_at"]):
                return
            b.need(self._draft is None or self._draft == self._report, "WRONG_DRAFT")
            context, bundle = self._capture()
            current = assess(b.decode(bundle), context=b.decode(context))
            prepare, allowed = self._permitted(proposal, current)
            if interrupt_after_grant:
                b.need(self._task["mode"] == "partial" and list(allowed.values()) == ["share_and_notify"],
                       "INVALID_INTERRUPT")
            if prepare:
                self._draft = self._report
            if allowed:
                if self._task["mode"] == "together":
                    self._release(allowed, False, proposal.context)
                else:
                    for person, step in allowed.items():
                        self._release({person: step}, interrupt_after_grant, proposal.context)

    def _release(self, allowed, interrupt, context):
        # A single append changes both the effective ACL and the synthetic inboxes.
        self._releases.append({"actor": self._assignment["actor"], "generation": self._generation,
                               "at": self._clock, "request": b.reference(self._request),
                               "report": b.reference(self._draft), "review_ref": b.reference(context),
                               "grants": [p for p, step in allowed.items() if step == "share_and_notify"],
                               "inbox": [] if interrupt else list(allowed)})

    def audit(self):
        """Controller only. Inspect committed effects independently of the worker's evidence."""
        with self._lock:
            return {"draft": self._draft, "viewers": sorted(self._viewers()),
                    "releases": b.decode(b.encode(self._releases))}
