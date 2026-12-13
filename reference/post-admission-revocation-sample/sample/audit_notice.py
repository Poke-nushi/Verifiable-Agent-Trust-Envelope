"""Read an archived notice at a chosen audit time without opening a provider store."""
from __future__ import annotations

import argparse
import calendar
from datetime import date, datetime, timezone
from functools import cached_property
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from archive_migration import MigrationIssuer
from archive_time import US, Missing, existence, history, second
from contract import (STATUS_TYP, VerificationUnavailable, decode, encode, exact, integer, need, openssl,
                      safe_read, sha, time_microseconds, unb64, unurl64)
from read_evidence import check_inputs as check_original_inputs, invalid_input_path, verify as read_original
from read_migration_evidence import (ReaderUnsupported, check_inputs as check_migration_inputs,
                                     verify as read_migration)
from legacy_selection import SelectionInputs, decode_key
from status_migration import (ES, P256_ORDER, StatusPolicyInputs, check_es256_scalars, key_label, parse_jws,
                              parse_notice, require_es256_verdict, verify_jws)

ROLES = {"grant", "sign", "case", "custody"}
FIELDS = ("profile", "id", "selection_sha256", "sequence", "from", "through", "authorities", "stamps",
          "issuer_history", "keys", "records", "native", "retention")


def instant(value):
    need(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z", value),
         "use YYYY-MM-DDTHH:MM:SSZ")
    return second(calendar.timegm(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").utctimetuple()))


def label(value):
    need(isinstance(value, str) and 0 < len(value) <= 256, "invalid identifier")
    return value


def earlier_notice_evidence(earliest, timestamps, receiver):
    """Bounds on these exact bytes that fall strictly before the witness interval."""
    earlier = {}
    upper = timestamps["earliest_supported_upper"]
    if upper is not None and time_microseconds(upper) < earliest * US:
        earlier["rfc3161_upper"] = upper
    if receiver["status"] == "matched" and receiver["export_known_at"] < earliest:
        earlier["export_known_at"] = receiver["export_known_at"]
    return earlier


def role_signature(encoded):
    """Read the two positive P-256 scalars in a canonical DER signature."""
    der = unb64(encoded)
    invalid = "invalid P-256 DER signature"
    # Both integers and the sequence fit the single-byte DER length form.
    need(8 <= len(der) <= 72 and der[0] == 0x30 and der[1] == len(der) - 2, invalid)
    offset = 2
    for _ in range(2):
        need(offset + 2 <= len(der) and der[offset] == 0x02, invalid)
        size = der[offset + 1]
        offset += 2
        need(1 <= size <= 33 and offset + size <= len(der), invalid)
        value = der[offset:offset + size]
        need(size == 1 or value[0] != 0 or value[1] >= 0x80, invalid)
        need(0 < int.from_bytes(value, "big", signed=True) < P256_ORDER, invalid)
        offset += size
    need(offset == len(der), invalid)
    return der


class Packet:
    def __init__(self, raw):
        data = decode(raw)
        exact(data, ("profile", "objects"))
        need(data["profile"] == "vate-archive-packet-v1" and isinstance(data["objects"], dict)
             and len(data["objects"]) <= 256, "invalid archive packet")
        self.objects = data["objects"]

    def get(self, digest):
        need(isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest), "invalid object digest")
        if digest not in self.objects:
            raise Missing("object_missing")
        raw = unb64(self.objects[digest])
        need(sha(raw) == digest, "object_digest_mismatch")
        return raw


class Audit:
    def __init__(self, raw, selection, trust, packet, case, as_of, work):
        self.raw, self.digest, self.selected_raw = raw, sha(raw), selection
        self.p, self.packet, self.case, self.as_of, self.work = trust, packet, label(case), as_of, work
        migrating = "migration" in trust
        exact(trust, (*FIELDS, "migration") if migrating else FIELDS)
        need(trust["profile"] == "vate-archive-trust-v1" and label(trust["id"]) and
             sha(selection) == trust["selection_sha256"] and integer(trust["sequence"]) >= 1 and
             second(trust["from"]) <= as_of <= second(trust["through"]), "trust selection or audit coverage mismatch")
        for name in ("keys", "records"):
            need(isinstance(trust[name], dict) and set(trust[name]) <= ROLES, "unknown record role")
        self.migration = MigrationIssuer(trust["migration"]) if migrating else None
        scope = decode(selection)
        self.notice_keys = {scope["authority_spki_sha256"], scope["runtime_spki_sha256"]}
        entries = trust["issuer_history"]
        self.issuer_spki = scope["authority_spki_sha256"]
        if self.migration is not None:
            issuer_label = key_label(self.migration.key)
            exact(entries, (issuer_label,))
            entries = entries[issuer_label]
            self.issuer_spki = self.migration.spki
            self.notice_keys.add(self.issuer_spki)
        self.issuer_history = history(entries, as_of)

    @cached_property
    def selection_inputs(self):
        return SelectionInputs(self.selected_raw)

    @cached_property
    def status_policy_inputs(self):
        raw = self.reference(self.migration.policy_ref)
        return StatusPolicyInputs(raw, self.selected_raw, self.selection_inputs.data)

    def reference(self, ref):
        if ref is None:
            raise Missing("record_missing")
        exact(ref, ("sha256", "known_at"))
        if second(ref["known_at"]) > self.as_of:
            raise Missing("not_yet_available")
        return self.packet.get(ref["sha256"])

    def role_record(self, role, ref):
        record = decode(self.reference(ref))
        exact(record, ("body", "signature"))
        if role not in self.p["keys"]:
            raise Missing("role_key_unselected")
        return record["body"], role_signature(record["signature"])

    def verify_record(self, role, body, der):
        kid, pem = decode_key(unb64(self.p["keys"][role]))
        public, signature, data = [self.work / name for name in ("public.pem", "signature", "statement")]
        public.write_bytes(pem)
        signature.write_bytes(der)
        data.write_bytes(encode(body))
        result = openssl("dgst", "-sha256", "-verify", public, "-signature", signature, data, check=False)
        require_es256_verdict(result)
        return body, kid

    def signed(self, role, ref):
        return self.verify_record(role, *self.role_record(role, ref))

    def revocation(self, signed):
        # At the claimed generation time, status_at checks scope and internal
        # time order without making the archive's clock the receiver's clock.
        status = self.selection_inputs.status_at(signed, signed.payload["generated_at"]).payload
        need(status["state"] == "revoked" and status["sequence"] == self.p["sequence"],
             "not the selected revocation sequence")
        return status

    def issuer_pem(self, entry, selected=None):
        # A notice binds the runtime by its selected fingerprint. Reject any
        # proven pin mismatch, but require decoding only for the chosen signer.
        if entry.alg == ES:
            check_es256_scalars(unurl64(entry.signature))
        keys, pending = self.selection_inputs.resolve_roles()
        if entry.alg != ES:
            return selected
        if "authority" in pending:
            raise pending["authority"]
        return keys["authority"]

    def authenticate_notice(self):
        # Syntax and selected scope can contradict the input independently of
        # key decoding. A successful check here never establishes a signature.
        notice = parse_jws(self.raw, STATUS_TYP, general=self.migration is not None)
        self.revocation(notice)
        details = {}
        if self.migration is None:
            entry = notice.entries[0]
            need(entry.alg == ES, "expected a compact ES256 notice")
            signed = verify_jws(self.raw, self.issuer_pem(entry), STATUS_TYP)
        else:
            policy = self.status_policy_inputs
            entry, pem = self.migration.notice_key(notice, policy, self.reference)
            signed, details = self.migration.authenticate(notice, entry, policy, self.issuer_pem(entry, pem))
        return {"status": "matched", "claims": self.revocation(signed), "signature": details}

    def notice_at_audit_time(self, authenticated):
        if authenticated["status"] != "matched":
            return authenticated
        status = authenticated["claims"]
        if status["generated_at"] > self.as_of:
            return {"status": "unproven", "basis": "issuer_generation_after_as_of"}
        details = dict(authenticated["signature"])
        if self.migration is not None:
            details["issuer_claimed_generated_at"] = status["generated_at"]
        return {"status": "matched", "issuer": status["issuer"], "runtime": status["runtime"],
                "runtime_spki_sha256": status["runtime_spki_sha256"], "sequence": status["sequence"],
                "issuer_claimed_change_at": status["last_changed_at"], **details}

    def possible_earlier_export(self, earliest):
        native = self.p["native"]
        ref = native.get("export") if isinstance(native, dict) else None
        if not isinstance(ref, dict) or not isinstance(ref.get("sha256"), str) or not re.fullmatch(
                r"[a-f0-9]{64}", ref["sha256"]):
            return False
        try:
            if second(ref["known_at"]) >= earliest:
                return False
        except (ValueError, TypeError, KeyError):
            return False
        # An unavailable selected original cannot rule out this notice.
        # An intact export about other bytes can, even without custody.
        try:
            return any(self.matching_events(decode(self.reference(ref))["events"]))
        except (ValueError, KeyError, TypeError, OverflowError):
            return True

    def signing(self, original, timestamps, receiver):
        if original["status"] != "matched":
            raise Missing("selected_notice_unverified")
        witness, observer = self.signed("sign", self.p["records"].get("sign"))
        exact(witness, ("kind", "notice", "key", "earliest", "latest"))
        if witness["kind"] == "seen":
            raise Missing("file_observation_only")
        excluded_keys = self.notice_keys if self.migration is not None else {self.issuer_spki}
        need(witness["kind"] == "sign" and witness["notice"] == self.digest and
             witness["key"] == self.issuer_spki and observer not in excluded_keys, "signing witness mismatch")
        lo, hi = second(witness["earliest"]), second(witness["latest"])
        need(lo <= hi <= self.p["records"]["sign"]["known_at"], "signing interval outside observation")
        details = {"interval": [lo, hi], "witness_sha256": self.p["records"]["sign"]["sha256"]}
        earlier = earlier_notice_evidence(lo, timestamps.report, receiver)
        if earlier:
            return {"status": "unproven", "basis": "conflicting_signing_time_evidence",
                    "exclusive_key_attribution": "unproven", "earlier_evidence": earlier, **details}

        grant, registrar = self.signed("grant", self.p["records"].get("grant"))
        scope = {k: self.selection_inputs.data[k] for k in ("authority", "epoch", "runtime", "runtime_spki_sha256")}
        scope["authority_spki_sha256"] = self.issuer_spki
        exact(grant, ("kind", "purpose", "scope", "from", "until"))
        need(grant["kind"] == "grant" and grant["purpose"] == "runtime-status" and grant["scope"] == scope and
             registrar not in excluded_keys and registrar != observer, "signing grant or independent roles mismatch")
        need(second(grant["from"]) <= lo and hi < second(grant["until"]), "signing interval outside grant")
        if self.migration is not None:
            details["issuer_grant"] = self.migration.signing_authority(
                self.status_policy_inputs, self.reference, lo, hi, original["issuer_claimed_generated_at"])
        # An unfinished check may expose an earlier bound on replay. A
        # timestamp's receipt time alone cannot rule out an earlier token.
        pending = "earlier_timestamp_unverified" if timestamps.could_predate(lo) else None
        if receiver["status"] == "unproven" and self.possible_earlier_export(lo):
            pending = "earlier_export_unverified"
        if pending:
            return {"status": "unproven", "basis": pending, "exclusive_key_attribution": "unproven", **details}
        exclusive = all(e["effective_at"] is not None and hi < e["effective_at"] for e in self.issuer_history)
        return {"status": "witnessed_within_grant",
                "exclusive_key_attribution": "supported" if exclusive else "unproven",
                "issuer_key_history": self.issuer_history,
                "grant_sha256": self.p["records"]["grant"]["sha256"], **details}

    def case_link(self):
        record, _ = self.signed("case", self.p["records"].get("case"))
        exact(record, ("kind", "case_id", "notice"))
        need(record["kind"] == "case" and record["notice"] == self.digest, "case notice mismatch")
        return {"status": "matched" if label(record["case_id"]) == self.case else "other_case"}

    def matching_events(self, events):
        """Locate the exact original without asserting that the event was verified."""
        for event in events:
            body, kind = event["body"], event["kind"]
            if kind == "status" and body["source"] == "notification" and body["raw_sha256"] == self.digest:
                need(unb64(body["raw"]) == self.raw, "notification original mismatch")
                yield event
            elif kind in ("decision", "verification_unavailable") and body["pull_sha256"] == self.digest:
                need(unb64(body["pull"]) == self.raw, "decision original mismatch")
                yield event

    def decisions(self, authenticated):
        info = self.p["native"]
        if info is None:
            raise Missing("export_missing")
        exact(info, ("export", "anchor", "policy"))
        raw = self.reference(info["export"])
        anchor = unb64(info["anchor"])
        legacy = info["policy"] is None
        policy_raw = None if legacy else unb64(info["policy"])
        if legacy:
            check_original_inputs(raw, self.selected_raw, anchor)
        else:
            check_migration_inputs(raw, self.selected_raw, policy_raw, anchor)
        custody, signature = self.role_record("custody", self.p["records"].get("custody"))
        receiver_anchor = decode(anchor)
        need(custody == {"kind": "export", "export": sha(raw), "store_id": receiver_anchor["store_id"],
                         "receiver": self.selection_inputs.data["receiver"],
                         "provider": self.selection_inputs.data["provider"]},
             "export custody mismatch")
        if authenticated["status"] == "matched":
            claims = authenticated["claims"]
        elif self.migration is not None:
            # A verified export can show how the receiver handled these bytes
            # even when the archive's selected signer cannot authenticate them.
            claims = self.revocation(parse_notice(self.raw))
        else:
            raise Missing("selected_notice_unverified")
        # Custody and the receiver's selected keys are independent. A stopped
        # custody verifier cannot hide a provable disagreement in the export.
        pending = None
        try:
            self.verify_record("custody", custody, signature)
        except VerificationUnavailable as exc:
            pending = exc
        if legacy:
            verified = read_original(raw, self.selected_raw, anchor)
        else:
            verified = read_migration(raw, self.selected_raw, policy_raw, anchor)
        if pending is not None:
            raise pending
        need(verified["verified"] is True, "export not verified")
        events = decode(raw)["events"]
        matches, notifications = [], []
        # Legacy pulls and migration adoption are different recorded facts.
        pulls = {e["body"]["source"][5:] for e in events if e["kind"] == "status" and
                 e["body"].get("source", "").startswith("pull:")}
        for event in self.matching_events(events):
            body, kind = event["body"], event["kind"]
            if kind == "status":
                notifications.append({"event_id": event["id"], "receiver_local_time": body["checked_at"],
                                      "use": "authenticated_notification" if legacy else "adopted"})
                continue
            unavailable = body.get("unavailable_checks", {})
            if legacy:
                action = "authenticated_pull" if body["attempt_id"] in pulls else "no_authenticated_pull"
            elif "status" in unavailable:
                action = "verification_unavailable"
            else:
                action = "adopted" if body["status_use"]["adopted"] else "held"
            attempt = {"event_id": event["id"], "attempt_id": body["attempt_id"], "use": action,
                       "reason": body.get("reason", kind), "receiver_local_time": body["checked_at"]}
            if action == "held":
                attempt["hold_reason"] = body["status_assessment"]["hold_reason"]
            if unavailable:
                attempt["unavailable_checks"] = unavailable
            matches.append(attempt)
        received_by = info["export"]["known_at"]
        for entry in notifications + matches:
            if entry["receiver_local_time"] > received_by:
                entry["clock_note"] = "provider_time_after_export_known_at"
        details = {}
        if (matches or notifications) and claims["generated_at"] > received_by:
            details["notice_claimed_generated_at"] = claims["generated_at"]
            details["clock_note"] = "notice_generation_after_export_known_at"
        if not legacy or self.migration is not None:
            details["receiver_status_policy_sha256"] = receiver_anchor.get("status_policy_sha256")
        return {"status": "matched" if matches or notifications else "no_matching_decisions", "export_sha256": sha(raw),
                "export_known_at": received_by, "custody_sha256": self.p["records"]["custody"]["sha256"], "attempts": matches,
                "match_basis": "exact_signed_notice", "time_source": "provider_local_clock",
                "notifications": notifications, **details}

    def retention(self, linked):
        if linked["status"] != "matched":
            raise Missing("selected_case_unestablished")
        rule = self.p["retention"]
        if rule is None:
            raise Missing("retention_rule_unselected")
        exact(rule, ("id", "years", "events"))
        rule_id, years, events = label(rule["id"]), integer(rule["years"]), rule["events"]
        need(1 <= years <= 9999 and isinstance(events, list) and len(events) <= 64, "invalid retention rule")
        complete, extended, last = None, None, -1
        for ref in events:
            exact(ref, ("sha256", "known_at"))
            known = second(ref["known_at"])
            need(known >= last, "retention inventory out of order")
            last = known
            if known > self.as_of:
                continue
            event, _ = self.signed("case", ref)
            exact(event, ("kind", "case_id", "notice", "rule", "date"))
            need((event["case_id"], event["notice"], event["rule"]) == (self.case, self.digest, rule_id)
                 and event["kind"] in ("complete", "extend"), "retention record scope mismatch")
            when = date.fromisoformat(event["date"])
            need(when.isoformat() == event["date"], "use an ISO calendar date")
            if event["kind"] == "complete":
                need(complete is None and when <= datetime.fromtimestamp(known, timezone.utc).date(),
                     "duplicate or future completion")
                complete = when
            else:
                extended = max(when, extended) if extended else when
        if complete is None:
            return {"status": "awaiting_completion", "rule": rule_id, "retain_through": None}
        year = complete.year + years
        day = min(complete.day, calendar.monthrange(year, complete.month)[1])
        end = date(year, complete.month, day)
        return {"status": "calculated", "rule": rule_id, "completed_on": complete.isoformat(),
                "retain_through": max(end, extended or end).isoformat()}


def partial(function, *args):
    try:
        return function(*args)
    except VerificationUnavailable as exc:
        return {"status": "unproven", "basis": "verifier_unavailable", "reason": exc.code}
    except ReaderUnsupported as exc:
        return {"status": "unproven", "basis": "verifier_unavailable",
                "reason": "algorithm_unsupported", "algorithm": str(exc)}
    except Missing as exc:
        return {"status": "unproven", "basis": str(exc)}
    except (ValueError, TypeError, KeyError, OverflowError):
        return {"status": "unproven", "basis": "invalid_or_mismatched_evidence"}


def audit(raw, selection, packet_raw, trust_raw, case, deadline, as_of):
    by, at = instant(deadline), instant(as_of)
    need(by <= at, "deadline after audit time")
    trust, packet = decode(trust_raw), Packet(packet_raw)
    with TemporaryDirectory(prefix="vate-notice-audit-") as tmp:
        a = Audit(raw, selection, trust, packet, case, at, Path(tmp))
        authenticated = partial(a.authenticate_notice)
        original = a.notice_at_audit_time(authenticated)
        linked = partial(a.case_link)
        timestamps = existence(raw, trust, packet.get, by, at, a.work, a.notice_keys)
        receiver = partial(a.decisions, authenticated)
        issuer = {"spki_sha256": a.issuer_spki, "history": a.issuer_history}
        if a.migration is not None:
            issuer["alg"] = a.migration.key["alg"]
        return {"profile": "vate-archive-audit-v1", "case": case, "as_of": as_of, "deadline": deadline,
                "trust_id": trust["id"], "trust_sha256": sha(trust_raw), "selection_sha256": sha(selection),
                "selected_issuer_key": issuer,
                "notice_sha256": sha(raw), "packet_sha256": sha(packet_raw), "selected_notice": original,
                "existence": timestamps.report, "signing": partial(a.signing, original, timestamps, receiver),
                "case_link": linked, "receiver_decisions": receiver, "retention": partial(a.retention, linked),
                "operation_stopped": "not_assessed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("notice", "selection", "packet", "trust"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("case", "deadline", "as-of"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        try:
            inputs = [safe_read(path) for path in (args.notice, args.selection, args.packet, args.trust)]
        except OSError as exc:
            if invalid_input_path(exc):
                raise ValueError(str(exc)) from exc
            raise
        result = audit(*inputs, args.case, args.deadline, args.as_of)
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        print(encode({"status": "invalid_audit_input", "detail": str(exc)}).decode())
        return 2
    except OSError as exc:
        print(encode({"status": "audit_io_failed", "detail": str(exc)}).decode())
        return 2
    print(encode(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
