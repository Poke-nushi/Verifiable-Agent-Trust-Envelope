"""Provider for ``local-runtime-status-migration-demo-v1`` stores.

Attempt consumption, the acceptance transaction, the file effect, and query/export
are the shared ``Provider`` code. This module adds the status rules of the migration
profile: which signatures a notice needs at the decision time, one successor-key
registration, and a status history compared by signed payload bytes.
"""
from __future__ import annotations

from pathlib import Path
import sqlite3

from contract import MAX, VerificationUnavailable, b64, decode, integer, need, safe_read, sha, unurl64
from legacy_selection import live_selection
from profiles import APPLICATION_IDS, MIGRATION_PROFILE, ProfileMismatch, anchor_profile
from provider import EvidenceCapacity, Provider, StatusTurn, create_store
from status_migration import (MAX_KEY, Declined, StatusPolicy, assess, check_registration, check_signatures,
                              parse_notice, registration_grant, registration_outcome)

# Space outside the event bodies and the accepted-decision copy. The operation permits
# at most 8 files of 4096 bytes: <45 KiB for base64 bytes and names, <9 KiB for all
# inventories and native-result copies. The remainder covers fixed envelope and summary
# fields, plus a final clock observation and closure. The native commit uses this reserve.
EXPORT_RESERVE = 64 * 1024


def fixed_export_bytes(selection_raw, policy_raw):
    return EXPORT_RESERVE + sum(4 * ((len(raw) + 2) // 3) for raw in (selection_raw, policy_raw))


OFFERED_KEY_FILE = "authority-status-key.pem"
SCHEMA = """
          CREATE TABLE profile (singleton INTEGER PRIMARY KEY CHECK(singleton=1), profile TEXT NOT NULL,
            status_policy_sha256 TEXT NOT NULL);
          CREATE TABLE status_versions (issuer TEXT NOT NULL, runtime_spki_sha256 TEXT NOT NULL,
            epoch TEXT NOT NULL, sequence INTEGER NOT NULL, payload_sha256 TEXT NOT NULL,
            PRIMARY KEY (issuer, runtime_spki_sha256, epoch, sequence));
          CREATE TABLE registration (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            event_id INTEGER UNIQUE NOT NULL, statement BLOB NOT NULL, successor_pem BLOB NOT NULL);
        """


class ContinuationUnsupported(ValueError):
    """A new store was requested as the continuation of an earlier one."""


def initialize(case: Path, selection_raw: bytes, policy_raw: bytes, *, journal="WAL", continues=None):
    """Create a NEW empty store for the migration profile; never recovery or conversion.

    ``continues`` names an earlier case this store is meant to carry on. That is
    refused: an empty ledger would not contain the earlier store's revocations,
    conflicts, acceptance, or partial effects.
    """
    if continues is not None:
        raise ContinuationUnsupported("store_continuation_unsupported")
    # The first event contains a UUID, profile name and two SHA-256 digests.
    if fixed_export_bytes(selection_raw, policy_raw) + 512 > MAX:
        raise EvidenceCapacity()
    policy = StatusPolicy(policy_raw, live_selection(selection_raw))
    create_store(case, selection_raw, journal, APPLICATION_IDS[MIGRATION_PROFILE],
                 files={"status-policy.json": policy_raw},
                 schema=SCHEMA + f"INSERT INTO profile VALUES (1,'{MIGRATION_PROFILE}','{policy.sha256}');",
                 identity={"profile": MIGRATION_PROFILE, "status_policy_sha256": policy.sha256})


class MigrationTurn(StatusTurn):
    def __init__(self, basis, registered):
        super().__init__()
        self.basis, self.registered = basis, registered
        self.offered = self.notice = self.checks = self.assessment = None
        self.malformed = False


class Adopted:
    """A notice adopted at one decision time. ``payload`` and ``raw`` are read by the shared path."""
    def __init__(self, notice, assessment, offered, basis):
        self.notice, self.assessment, self.offered, self.basis = notice, assessment, offered, basis
        self.payload, self.raw = notice.payload, notice.raw


class MigrationProvider(Provider):
    PROFILE = MIGRATION_PROFILE
    APPLICATION_ID = APPLICATION_IDS[MIGRATION_PROFILE]
    ANCHOR_FIELDS = frozenset({"profile", "store_id", "selection_sha256", "status_policy_sha256",
                               "db_dev", "db_ino"})

    def configure(self):
        self.policy_raw = safe_read(self.case / "status-policy.json")
        self.policy = StatusPolicy(self.policy_raw, self.selection)
        self.fixed_bytes = fixed_export_bytes(self.selection.raw, self.policy_raw)
        need(self.anchor["status_policy_sha256"] == self.policy.sha256, "anchor status policy mismatch")

    def check_identity(self, c):
        need(safe_read(self.case / "status-policy.json") == self.policy_raw, "status policy changed")
        rows = c.execute("SELECT * FROM profile").fetchall()
        need(len(rows) == 1 and rows[0]["profile"] == MIGRATION_PROFILE and
             rows[0]["status_policy_sha256"] == self.policy.sha256, "wrong store profile or status policy")

    def fits_export(self, c):
        # SQLite stores these canonical JSON bodies as bytes. Each event also has an
        # ASCII kind, at most 19 id digits and at most 26 bytes of JSON punctuation.
        # The accepted decision appears a second time in the envelope.
        events = c.execute("SELECT coalesce(sum(length(body) + length(kind) + 48), 0) "
                           "FROM events WHERE kind != 'native'").fetchone()[0]
        accepted = c.execute("SELECT coalesce(sum(length(body)), 0) FROM accepted").fetchone()[0]
        return self.fixed_bytes + events + accepted <= MAX

    def history_closed(self, c):
        return bool(c.execute("SELECT 1 FROM events WHERE kind='capacity_reached' LIMIT 1").fetchone()
                    or not self.fits_export(c))

    def check_export_size(self, size):
        if size > MAX:  # A store written before capacity enforcement may already be oversized.
            raise EvidenceCapacity()

    def query_record(self, c):
        return {"history_closed": "evidence_capacity_reached"} if self.history_closed(c) else {}

    def begin_write(self, c):
        super().begin_write(c)
        if self.history_closed(c):
            # Includes stores created before the bound was enforced. No history is pruned.
            raise EvidenceCapacity()
        c.execute("SAVEPOINT history_write")

    def commit_write(self, c, now=None):
        if self.fits_export(c):
            c.commit()
            return
        # Keep the write lock: another admission must not slip between rollback and
        # closure (especially when what did not fit was an authenticated revocation).
        c.execute("ROLLBACK TO history_write")
        if now is not None:
            self.clock_check(c, now, changes_only=True)
        self.event(c, "capacity_reached", {})
        c.commit()
        raise EvidenceCapacity()

    def registration(self, c):
        """The one stored successor grant, read in the caller's transaction."""
        row = c.execute("SELECT * FROM registration").fetchone()
        if row is None:
            return None
        statement, pem = bytes(row["statement"]), bytes(row["successor_pem"])
        claims = decode(unurl64(statement.decode("ascii").split(".")[1]))
        return {**registration_grant(claims, statement, pem), "event_id": row["event_id"]}

    # ---- Status rules of this profile ----

    def begin_status(self, c, consumed_event):
        # Candidate keys are fixed here, in the store's own order, before any signature check.
        return MigrationTurn(consumed_event, self.registration(c))

    def read_status(self, turn):
        super().read_status(turn)
        if turn.pull is not None:
            try:
                turn.offered = safe_read(self.case / OFFERED_KEY_FILE, MAX_KEY)
            except (ValueError, OSError):
                pass  # An offered key is optional and proves no authority.
        return turn.pull

    def authenticate_status(self, turn):
        try:
            turn.notice = parse_notice(turn.pull)
        except ValueError:
            turn.malformed = True
            raise
        turn.checks = check_signatures(turn.notice, self.policy,
                                       self.policy.candidates(turn.registered, turn.offered))
        return turn

    def status_at(self, c, authenticated, now, clock_ok, turn):
        # The registration and the clock are read under the acceptance write lock.
        turn.assessment = assess(self.selection, self.policy, turn.notice, turn.checks,
                                 self.registration(c), now, clock_ok)
        need(turn.assessment["adopted"], "status not adopted")
        return Adopted(turn.notice, turn.assessment, turn.offered, turn.basis)

    def status_unavailable(self, turn):
        found = turn.assessment
        if found is None or found["verification"] != "unavailable":
            return None
        return next(row["unavailable"] for row in found["signatures"]
                    if row["result"] == "unavailable" and row["alg"] in found["required"])

    def status_record(self, turn, verified, now, state):
        permits = bool(verified is not None and not state["conflict"] and not state["revoked"] and
                       verified.payload["sequence"] == state["sequence"] and
                       self.selection.fresh(verified.payload, now) and verified.payload["state"] == "active")
        return {"offered_key": b64(turn.offered) if turn.offered is not None else None,
                "offered_key_sha256": sha(turn.offered) if turn.offered is not None else None,
                "candidate_basis": turn.basis, "status_assessment": turn.assessment,
                # Whether the notice was adopted and whether its state permits work are separate facts.
                "status_use": {"adopted": verified is not None, "permits_operation": permits}}

    def status_refusal(self, turn):
        if turn.malformed:
            return "status_malformed"
        if turn.pull is None or turn.assessment is None:
            return "status_unavailable"
        return turn.assessment["hold_reason"]

    def merge_status(self, c, adopted, now, source):
        """Called only for a notice adopted at ``now`` under the signatures then required."""
        s, payload_sha256 = adopted.payload, adopted.assessment["payload_sha256"]
        version = (s["issuer"], s["runtime_spki_sha256"], s["epoch"], s["sequence"])
        # One issuer, runtime key, epoch, and sequence names one payload. The same payload
        # under another signature algorithm is a repeat; different payload bytes conflict.
        c.execute("INSERT OR IGNORE INTO status_versions VALUES (?,?,?,?,?)", (*version, payload_sha256))
        first = c.execute("SELECT payload_sha256 FROM status_versions WHERE issuer=? AND runtime_spki_sha256=? "
                          "AND epoch=? AND sequence=?", version).fetchone()[0]
        current = c.execute("SELECT * FROM state").fetchone()
        conflict = bool(current["conflict"] or first != payload_sha256)
        revoked = bool(current["revoked"] or s["state"] == "revoked")
        if s["sequence"] > current["sequence"]:
            c.execute("UPDATE state SET sequence=?,raw=?,signing_input_sha256=NULL", (s["sequence"], adopted.raw))
        c.execute("UPDATE state SET revoked=?,conflict=?", (int(revoked), int(conflict)))
        self.event(c, "status", {
            "raw": b64(adopted.raw), "raw_sha256": sha(adopted.raw),
            "offered_key": b64(adopted.offered) if adopted.offered is not None else None,
            "offered_key_sha256": sha(adopted.offered) if adopted.offered is not None else None,
            "candidate_basis": adopted.basis, "payload_sha256": payload_sha256, "checked_at": now,
            "source": source, "assessment": adopted.assessment, "revoked": revoked, "conflict": conflict})

    def notify(self, raw: bytes, offered_key=None):
        """Keep local clock changes even when the received status is held."""
        try:
            notice = parse_notice(raw)
            need(offered_key is None or (type(offered_key) is bytes and len(offered_key) <= MAX_KEY),
                 "invalid offered key")
        except ValueError:
            return {"status": "not_stored", "reason": "status_malformed"}
        try:
            with self.connect() as c:
                c.execute("BEGIN")
                basis = c.execute("SELECT max(id) FROM events").fetchone()[0]
                registered = self.registration(c)
            checks = check_signatures(notice, self.policy, self.policy.candidates(registered, offered_key))
            with self.connect() as c:
                self.begin_write(c)
                now = integer(self.clock())
                clock_ok = self.clock_check(c, now, changes_only=True)
                assessment = assess(self.selection, self.policy, notice, checks, self.registration(c), now, clock_ok)
                if not assessment["adopted"]:
                    # Not a revocation and not a queue entry. The same notice can be presented again.
                    self.commit_write(c, now)
                    return {"status": "not_stored", "reason": assessment["hold_reason"]}
                self.merge_status(c, Adopted(notice, assessment, offered_key, basis), now, "notification")
                self.commit_write(c, now)
            return {"status": "stored"}
        except EvidenceCapacity as exc:
            return {"status": "not_stored", "reason": str(exc), "next": "query"}
        except (ValueError, OSError, sqlite3.Error):
            return {"status": "not_stored", "reason": "store_unavailable"}

    def register(self, statement_raw: bytes, offered_pem: bytes):
        """Check one successor-key registration and record it in the store's write order.

        Input and authentication failures return before the write. A committed
        registration event describes an authenticated statement.
        """
        if not (type(statement_raw) is bytes and type(offered_pem) is bytes and len(offered_pem) <= MAX_KEY):
            return {"status": "declined", "reason": "registration_malformed"}
        claims = refusal = None
        try:
            claims = check_registration(self.policy, statement_raw, offered_pem)
        except Declined as exc:
            if not exc.authenticated:
                return {"status": "declined", "reason": exc.reason}
            refusal = exc.reason
        except VerificationUnavailable as exc:
            return {"status": "unknown", "reason": "verification_unavailable", "unavailable": exc.code}
        try:
            with self.connect() as c:
                self.begin_write(c)
                now = integer(self.clock())
                if not self.clock_check(c, now):
                    self.commit_write(c, now)
                    return {"status": "declined", "reason": "clock_uncertain"}
                existing = self.registration(c)
                outcome = refusal or registration_outcome(claims, existing["claims"] if existing else None, now)
                event_id = self.event(c, "key_registration", {
                    "checked_at": now, "statement": b64(statement_raw), "statement_sha256": sha(statement_raw),
                    "offered_key": b64(offered_pem), "offered_key_sha256": sha(offered_pem), "outcome": outcome})
                if outcome == "registered":
                    c.execute("INSERT INTO registration VALUES (1,?,?,?)", (event_id, statement_raw, offered_pem))
                stored = self.registered_summary(self.registration(c))
                self.commit_write(c, now)
        except EvidenceCapacity as exc:
            return {"status": "unknown", "reason": str(exc), "next": "query"}
        except (ValueError, OSError, sqlite3.Error):
            return {"status": "unknown", "reason": "store_unavailable"}
        if outcome in ("registered", "already_registered"):
            # A repeated approval returns the one existing registration; it adds none.
            return {"status": outcome, "registration": stored}
        return {"status": "declined", "reason": outcome}

    @staticmethod
    def registered_summary(registered):
        return None if registered is None else {
            name: registered[name] for name in ("event_id", "key", "not_before", "expires_at", "payload_sha256")}

    def snapshot_record(self, c):
        state = c.execute("SELECT * FROM state").fetchone()
        return {"status_policy": b64(self.policy.raw), "status_policy_sha256": self.policy.sha256,
                "registration": self.registered_summary(self.registration(c)),
                "status_state": {"sequence": state["sequence"], "revoked": bool(state["revoked"]),
                                 "conflict": bool(state["conflict"])}}


def open_provider(case: Path, selected_profile=None, **kwargs):
    """Open an existing store with the rules of its own profile.

    ``selected_profile`` is the caller's expectation. A store of another profile is
    reported as a mismatch; it is never read under the other profile's rules.
    """
    found = anchor_profile(decode(safe_read(case.absolute() / "anchor.json")))
    if selected_profile is not None and selected_profile != found:
        raise ProfileMismatch(selected_profile, found)
    return (MigrationProvider if found == MIGRATION_PROFILE else Provider)(case, **kwargs)
