"""Read an archived notice at a chosen audit time without opening a provider store."""
from __future__ import annotations

import argparse
import calendar
from datetime import date, datetime, timezone
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from archive_time import Missing, existence, history, second
from contract import (Selection, VerificationUnavailable, decode, encode, exact, integer, need, openssl,
                      safe_read, sha, spki, unb64)
from read_evidence import verify as read_original
from read_migration_evidence import ReaderUnsupported, verify as read_migration

ROLES = {"grant", "sign", "case", "custody"}
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
FIELDS = ("profile", "id", "selection_sha256", "sequence", "from", "through", "authorities", "stamps",
          "issuer_history", "keys", "records", "native", "retention")


def instant(value):
    need(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z", value),
         "use YYYY-MM-DDTHH:MM:SSZ")
    return second(calendar.timegm(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").utctimetuple()))


def label(value):
    need(isinstance(value, str) and 0 < len(value) <= 256, "invalid identifier")
    return value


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
        exact(trust, FIELDS)
        need(trust["profile"] == "vate-archive-trust-v1" and label(trust["id"]) and
             sha(selection) == trust["selection_sha256"] and integer(trust["sequence"]) >= 1 and
             second(trust["from"]) <= as_of <= second(trust["through"]), "trust selection or audit coverage mismatch")
        for name in ("keys", "records"):
            need(isinstance(trust[name], dict) and set(trust[name]) <= ROLES, "unknown record role")
        self.issuer_history = history(trust["issuer_history"], as_of)

    def reference(self, ref):
        if ref is None:
            raise Missing("record_missing")
        exact(ref, ("sha256", "known_at"))
        if second(ref["known_at"]) > self.as_of:
            raise Missing("not_yet_available")
        return self.packet.get(ref["sha256"])

    def signed(self, role, ref):
        record = decode(self.reference(ref))
        exact(record, ("body", "signature"))
        if role not in self.p["keys"]:
            raise Missing("role_key_unselected")
        der = role_signature(record["signature"])
        pem = unb64(self.p["keys"][role])
        kid = spki(pem)
        public, signature, data = [self.work / name for name in ("public.pem", "signature", "statement")]
        public.write_bytes(pem)
        signature.write_bytes(der)
        data.write_bytes(encode(record["body"]))
        result = openssl("dgst", "-sha256", "-verify", public, "-signature", signature, data, check=False)
        if result.returncode == 1 and result.stdout.strip() == b"Verification failure":
            raise ValueError("signature_invalid")
        if result.returncode != 0 or result.stdout.strip() != b"Verified OK":
            raise VerificationUnavailable("process_failed")
        return record["body"], kid

    def notice(self):
        selected = Selection(self.selected_raw)
        status = selected.status(self.raw, self.as_of).payload
        need(status["state"] == "revoked" and status["sequence"] == self.p["sequence"],
             "not the selected revocation sequence")
        return selected, {"status": "matched", "issuer": status["issuer"], "runtime": status["runtime"],
                          "runtime_spki_sha256": status["runtime_spki_sha256"], "sequence": status["sequence"],
                          "issuer_claimed_change_at": status["last_changed_at"]}

    def signing(self, selected):
        if selected is None:
            raise Missing("selected_notice_unverified")
        grant, registrar = self.signed("grant", self.p["records"].get("grant"))
        witness, observer = self.signed("sign", self.p["records"].get("sign"))
        scope = {k: selected.data[k] for k in ("authority", "authority_spki_sha256", "epoch",
                                                "runtime", "runtime_spki_sha256")}
        exact(grant, ("kind", "purpose", "scope", "from", "until"))
        exact(witness, ("kind", "notice", "key", "earliest", "latest"))
        if witness["kind"] == "seen":
            raise Missing("file_observation_only")
        need(grant["kind"] == "grant" and grant["purpose"] == "runtime-status" and grant["scope"] == scope and
             witness["kind"] == "sign" and witness["notice"] == self.digest and
             witness["key"] == scope["authority_spki_sha256"] and
             len({registrar, observer, witness["key"]}) == 3, "signing evidence or independent roles mismatch")
        lo, hi = second(witness["earliest"]), second(witness["latest"])
        need(second(grant["from"]) <= lo <= hi < second(grant["until"]) and
             hi <= self.p["records"]["sign"]["known_at"], "signing interval outside grant or observation")
        exclusive = all(e["effective_at"] is not None and hi < e["effective_at"] for e in self.issuer_history)
        return {"status": "witnessed_within_grant", "interval": [lo, hi],
                "exclusive_key_attribution": "supported" if exclusive else "unproven",
                "issuer_key_history": self.issuer_history,
                "grant_sha256": self.p["records"]["grant"]["sha256"],
                "witness_sha256": self.p["records"]["sign"]["sha256"]}

    def case_link(self):
        record, _ = self.signed("case", self.p["records"].get("case"))
        exact(record, ("kind", "case_id", "notice"))
        need(record["kind"] == "case" and record["notice"] == self.digest, "case notice mismatch")
        return {"status": "matched" if label(record["case_id"]) == self.case else "other_case"}

    def decisions(self, selected):
        if selected is None:
            raise Missing("selected_notice_unverified")
        info = self.p["native"]
        if info is None:
            raise Missing("export_missing")
        exact(info, ("export", "anchor", "policy"))
        raw = self.reference(info["export"])
        custody, _ = self.signed("custody", self.p["records"].get("custody"))
        exact(custody, ("kind", "export", "receiver", "provider", "store_id"))
        anchor = unb64(info["anchor"])
        need(custody == {"kind": "export", "export": sha(raw), "store_id": decode(anchor)["store_id"],
                         "receiver": selected.data["receiver"], "provider": selected.data["provider"]},
             "export custody mismatch")
        legacy = info["policy"] is None
        if legacy:
            verified = read_original(raw, self.selected_raw, anchor)
        else:
            verified = read_migration(raw, self.selected_raw, unb64(info["policy"]), anchor)
        need(verified["verified"] is True, "export not verified")
        events = decode(raw)["events"]
        matches, notifications = [], []
        # Legacy pulls and migration adoption are different recorded facts.
        pulls = {e["body"]["source"][5:] for e in events if e["kind"] == "status" and
                 e["body"].get("source", "").startswith("pull:")}
        for event in events:
            body, kind = event["body"], event["kind"]
            if (kind == "status" and body["source"] == "notification" and body["raw_sha256"] == self.digest):
                need(unb64(body["raw"]) == self.raw, "notification original mismatch")
                notifications.append({"event_id": event["id"], "receiver_local_time": body["checked_at"],
                                      "use": "authenticated_notification" if legacy else "adopted"})
            if kind not in ("decision", "verification_unavailable") or body["pull_sha256"] != self.digest:
                continue
            need(unb64(body["pull"]) == self.raw, "decision original mismatch")
            unavailable = body.get("unavailable_checks", {})
            if legacy:
                action = "authenticated_pull" if body["attempt_id"] in pulls else "no_authenticated_pull"
            elif "status" in unavailable:
                action = "verification_unavailable"
            else:
                action = "adopted" if body["status_use"]["adopted"] else "held"
            attempt = {"event_id": event["id"], "attempt_id": body["attempt_id"], "use": action,
                       "reason": body.get("reason", kind), "receiver_local_time": body["checked_at"]}
            if unavailable:
                attempt["unavailable_checks"] = unavailable
            matches.append(attempt)
        received_by = info["export"]["known_at"]
        for entry in notifications + matches:
            if entry["receiver_local_time"] > received_by:
                entry["clock_note"] = "provider_time_after_export_known_at"
        return {"status": "matched" if matches or notifications else "no_matching_decisions", "export_sha256": sha(raw),
                "export_known_at": received_by, "custody_sha256": self.p["records"]["custody"]["sha256"], "attempts": matches,
                "match_basis": "exact_signed_notice", "time_source": "provider_local_clock",
                "notifications": notifications}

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
    except (VerificationUnavailable, ReaderUnsupported):
        return {"status": "unproven", "basis": "verifier_unavailable"}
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
        notice = partial(a.notice)
        selected, original = notice if isinstance(notice, tuple) else (None, notice)
        linked = partial(a.case_link)
        scope = decode(selection)
        notice_keys = {scope[k] for k in ("authority_spki_sha256", "runtime_spki_sha256")}
        return {"profile": "vate-archive-audit-v1", "case": case, "as_of": as_of, "deadline": deadline,
                "trust_id": trust["id"], "trust_sha256": sha(trust_raw), "selection_sha256": sha(selection),
                "selected_issuer_key": {"spki_sha256": scope["authority_spki_sha256"], "history": a.issuer_history},
                "notice_sha256": sha(raw), "packet_sha256": sha(packet_raw), "selected_notice": original,
                "existence": existence(raw, trust, packet.get, by, at, Path(tmp), notice_keys),
                "signing": partial(a.signing, selected), "case_link": linked,
                "receiver_decisions": partial(a.decisions, selected), "retention": partial(a.retention, linked),
                "operation_stopped": "not_assessed"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("notice", "selection", "packet", "trust"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("case", "deadline", "as-of"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        result = audit(safe_read(args.notice), safe_read(args.selection), safe_read(args.packet),
                       safe_read(args.trust), args.case, args.deadline, args.as_of)
    except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
        print(encode({"status": "invalid_audit_input", "detail": str(exc)}).decode())
        return 2
    print(encode(result).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
