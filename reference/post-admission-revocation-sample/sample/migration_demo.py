"""Synthetic histories for ``local-runtime-status-migration-demo-v1``.

Each scenario creates a new store with disposable keys, sends status notices and
registrations through the provider's normal entry points, and then exports and
re-reads the evidence. Times are offsets in seconds from the fixed test clock.
"""
from __future__ import annotations

from contract import encode, exclusive_write, safe_read
from fixture import BASE, Case
from migration_fixture import MigrationCase, signed_notice
from migration_provider import open_provider
from profiles import MIGRATION_PROFILE
from read_evidence import verify
from read_migration_evidence import verify as verify_migration
from status_migration import ES, PQ, legacy_compact

BOTH = (ES, PQ)


class Script:
    """Drive one case and keep what each step returned."""
    def __init__(self, case):
        self.case, self.steps, self.offset = case, [], 0

    def at(self, offset):
        self.offset = offset
        self.case.clock.value = BASE + offset
        return self

    def note(self, action, label, result):
        self.steps.append({"action": action, "at": self.offset, "input": label, "status": result["status"],
                           "reason": result.get("reason")})
        return result

    def submit(self, label, raw=None, offered=None):
        if raw is not None:
            self.case.deliver(raw, offered) if isinstance(self.case, MigrationCase) else \
                (self.case.path / "authority-status.jws").write_bytes(raw)
        return self.note("submit", label, self.case.submit())

    def notify(self, label, raw, offered=None, provider=None):
        return self.note("notify", label, (provider or self.case.provider).notify(raw, offered))

    def register(self, label, **claims):
        return self.note("register", label, self.case.register(**claims))

    def fault(self, point):
        def hook(reached):
            if reached == point:
                raise RuntimeError("controlled synthetic fault")
        self.case.provider.hook = hook

    def when(self, point, action):
        def hook(reached):
            if reached == point:
                action()
        self.case.provider.hook = hook


def es256_before_overlap(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(5).submit("ES256 active")
    return s


def overlap_both_signatures(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(12).submit("ES256+ML-DSA-65 active", s.case.notice(BOTH))
    return s


def overlap_both_missing_one(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(12).submit("ES256 active")
    return s


def overlap_either_one_signature(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, overlap_rule="either"))
    s.at(12).submit("ES256 active")
    return s


def legacy_receiver_compact(path, keys, pq):
    # A receiver of the earlier profile reads the ES256 compact rebuilt from the same notice.
    s = Script(Case(path, keys))
    dual = signed_notice(s.case, pq, BOTH)
    s.at(12).submit("ES256+ML-DSA-65 active, general JWS JSON", dual)
    s.at(13).submit("ES256 compact rebuilt from the same notice", legacy_compact(dual))
    return s


def cutover_during_verification(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, overlap_rule="either"))
    notice = s.case.notice((ES,))
    s.at(19).notify("ES256 active during either-signature overlap", notice)
    s.when("after_pull", lambda: s.at(20))
    s.submit("same ES256 notice; decision time reaches the PQ requirement", notice)
    return s


def cutover_held_then_revoked(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(20).submit("ES256 revoked", s.case.notice((ES,), sequence=2, state="revoked"))
    s.case.restart()
    s.at(21).submit("ML-DSA-65 revoked, same payload", s.case.notice((PQ,), sequence=2, state="revoked"))
    return s


def revocation_survives_cutover(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, overlap_rule="either"))
    s.at(15).submit("ES256 revoked", s.case.notice((ES,), sequence=2, state="revoked"))
    s.case.restart()
    s.at(21).submit("ML-DSA-65 active, higher sequence",
                    s.case.notice((PQ,), sequence=3, generated_at=BASE + 20, last_changed_at=BASE + 20))
    return s


def resigned_same_payload(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(5).notify("ES256 active", s.case.notice((ES,)))
    s.at(21).submit("ML-DSA-65 active, same payload", s.case.notice((PQ,)))
    return s


def conflicting_payload(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(5).notify("ES256 active", s.case.notice((ES,)))
    s.at(21).submit("ML-DSA-65 suspended, same sequence", s.case.notice((PQ,), state="suspended"))
    return s


def adopted_but_not_permitting(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(21).submit("ML-DSA-65 active, update time passed", s.case.notice((PQ,), next_update_at=BASE + 21))
    s.at(22).submit("ML-DSA-65 suspended", s.case.notice((PQ,), sequence=2, state="suspended"))
    return s


def revoked_between_pull_and_acceptance(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    observer = open_provider(path, clock=s.case.clock)
    revoked = s.case.notice((PQ,), sequence=2, state="revoked")
    s.at(21)
    s.when("after_pull", lambda: s.notify("ML-DSA-65 revoked, separate provider connection", revoked, provider=observer))
    s.submit("ML-DSA-65 active", s.case.notice((PQ,)))
    return s


def revoked_after_acceptance(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    observer = open_provider(path, clock=s.case.clock)
    revoked = s.case.notice((PQ,), sequence=2, state="revoked")
    s.at(21)
    s.when("before_effect", lambda: s.notify("ML-DSA-65 revoked, separate provider connection", revoked, provider=observer))
    s.submit("ML-DSA-65 active", s.case.notice((PQ,)))
    return s


def accepted_before_revocation(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(5).submit("ES256 active")
    s.at(21).submit("ML-DSA-65 revoked", s.case.notice((PQ,), sequence=2, state="revoked"))
    return s


def partial_effect_then_revocation(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(5).fault("after_file_1")
    s.submit("ES256 active; fault after the first file")
    s.case.restart()
    s.at(21).submit("ML-DSA-65 revoked", s.case.notice((PQ,), sequence=2, state="revoked"))
    return s


def lost_response_then_retry(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq))
    s.at(21).fault("after_native")
    s.submit("ML-DSA-65 active; response lost", s.case.notice((PQ,)))
    s.case.restart()
    s.at(22).submit("ML-DSA-65 active; retry")
    return s


def successor_registration_revocation(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, successor="registrar"))
    key = pq.items["successor"]["public_pem"]
    revoked = s.case.notice((PQ,), sequence=2, state="revoked")
    s.at(20).submit("ML-DSA-65 revoked, successor not registered", revoked, key)
    s.at(21).register("registration for another purpose", purpose="runtime-possession-proof")
    s.at(22).submit("same notice", revoked, key)
    s.at(23).register("registration for runtime status")
    s.case.restart()
    s.at(24).submit("same notice, no key attached", revoked)
    return s


def successor_registration_active(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, successor="registrar"))
    key = pq.items["successor"]["public_pem"]
    active = s.case.notice((PQ,), sequence=2, generated_at=BASE + 20, last_changed_at=BASE + 20,
                           next_update_at=BASE + 80)
    s.at(20).notify("ML-DSA-65 revoked from an unapproved key",
                    s.case.notice((PQ,), pq_role="other", sequence=9, state="revoked"),
                    pq.items["other"]["public_pem"])
    s.at(21).submit("ML-DSA-65 active, successor not registered", active, key)
    s.at(22).register("registration for runtime status")
    s.at(22).register("the same approval signed again")
    s.case.restart()
    s.at(23).submit("same notice", active, key)
    return s


def registration_period_boundaries(path, keys, pq):
    s = Script(MigrationCase(path, keys, pq, successor="registrar"))
    period = {"not_before": BASE + 25, "expires_at": BASE + 40}
    s.at(26).register("registration valid from +25 until +40", **period)
    s.at(27).submit("ML-DSA-65 active issued at +20, before the period",
                    s.case.notice((PQ,), sequence=2, generated_at=BASE + 20, last_changed_at=BASE + 20,
                                  next_update_at=BASE + 80))
    s.at(39)
    s.when("after_pull", lambda: s.at(40))
    s.submit("ML-DSA-65 active issued at +30; decision time reaches the period end",
             s.case.notice((PQ,), sequence=3, generated_at=BASE + 30, last_changed_at=BASE + 30,
                           next_update_at=BASE + 90))
    return s


SCENARIOS = {
    "es256-before-overlap": es256_before_overlap,
    "overlap-both-signatures": overlap_both_signatures,
    "overlap-both-missing-one": overlap_both_missing_one,
    "overlap-either-one-signature": overlap_either_one_signature,
    "legacy-receiver-compact": legacy_receiver_compact,
    "cutover-during-verification": cutover_during_verification,
    "cutover-held-then-revoked": cutover_held_then_revoked,
    "revocation-survives-cutover": revocation_survives_cutover,
    "resigned-same-payload": resigned_same_payload,
    "conflicting-payload": conflicting_payload,
    "adopted-but-not-permitting": adopted_but_not_permitting,
    "revoked-between-pull-and-acceptance": revoked_between_pull_and_acceptance,
    "revoked-after-acceptance": revoked_after_acceptance,
    "accepted-before-revocation": accepted_before_revocation,
    "partial-effect-then-revocation": partial_effect_then_revocation,
    "lost-response-then-retry": lost_response_then_retry,
    "successor-registration-revocation": successor_registration_revocation,
    "successor-registration-active": successor_registration_active,
    "registration-period-boundaries": registration_period_boundaries,
}


def one(path, keys, pq, scenario):
    script = SCENARIOS[scenario](path, keys, pq)
    case = script.case
    observer = open_provider(path, clock=case.clock)
    query = observer.query()
    exported = observer.export(path / "evidence.json")
    raw = safe_read(path / "evidence.json")
    if observer.PROFILE == MIGRATION_PROFILE:
        checked = verify_migration(raw, case.selection_raw, case.policy_raw, observer.anchor_raw)
    else:
        checked = verify(raw, case.selection_raw, observer.anchor_raw)
    report = {"scenario": scenario, "profile": observer.PROFILE,
              "steps_order": "call_return_order", "steps": script.steps,
              "query": query, "reader": checked, "export_sha256": exported["raw_sha256"],
              "scope": "synthetic local keys, single operation/provider"}
    exclusive_write(path / "RESULT.json", encode(report))
    return {"scenario": scenario, "profile": observer.PROFILE,
            "steps": [[step["action"], step["status"], step["reason"]] for step in script.steps],
            "outcome": query["status"], "accepted": query["accepted"], "observed_files": len(query["files"]),
            "reader_verified": checked["verified"], "export_sha256": exported["raw_sha256"]}
