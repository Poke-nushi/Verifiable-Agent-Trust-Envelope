"""Counterexamples for the fixed receiving rules and the independent results check."""

import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import capture
import check
import exchange
import receive

HERE = Path(__file__).resolve().parent
U = exchange.U
FILES = check.fixed_files()
TABLE = json.loads(FILES["vectors.json"])


def raw(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value):
    return {"alg": "sha-256", "value": hashlib.sha256(raw(value)).hexdigest()}


def inputs(key="S1"):
    return check.inputs(FILES, TABLE, key)


def issued(start):
    return json.loads(start["issued"])["task"]


def message(task):
    return task["status"]["message"]


def metadata(task):
    return message(task)["metadata"][U]


def replace_saved(start, receipt):
    """Re-select the changed admission so this is not merely a byte mismatch."""
    choice = json.loads(start["choice"])
    choice["selected_admission"] = digest(receipt)
    choice["stored_sha256"]["admission"] = digest(receipt)["value"]
    start.update(admission=raw(receipt), choice=raw(choice))
    task = issued(start)
    metadata(task)["admission_receipt"]["digest"] = digest(receipt)
    metadata(task)["decision"] = receipt["decision"]["outcome"]
    start["issued"] = raw({"task": task})


def deliver(delivery, report):
    task = json.loads(delivery["completed"])
    metadata(task)["post_execution_receipt"]["digest"] = digest(report)
    metadata(task)["issued_at"] = report["issued_at"]
    delivery.update(completed=raw(task), post=raw(report))


class ReceiverTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.assessor = receive.RecipientAssessor(expected_api_contract=receive.API)
        start, delivery = inputs()
        cls.initial = receive.read_issuance(start)
        cls.saved = receive.select(start, cls.initial, cls.assessor, {"checked": []})

    def stopped(self, start, delivery, reason):
        result, details = receive.assess(start, delivery, self.assessor)
        self.assertEqual(result, {"reported_amount": "not_assessed", "first_stop": reason,
                                  "same_as_requested_amount": None})
        return details

    def resume(self, delivery, saved=None):
        details = {"checked": []}
        retrieval = receive.read_retrieval(delivery["completed_http"], delivery["completed"], self.initial)
        result = receive.resume(saved or self.saved, retrieval, delivery["post"], self.assessor, details)
        return result, details

    def test_changing_only_the_adopted_admission_changes_attribution(self):
        first, second = inputs("S2")
        other, same_delivery = inputs("S3")
        self.assertEqual(second, same_delivery)
        left, right = json.loads(first["admission"]), json.loads(other["admission"])
        self.assertNotEqual(left.pop("expires_at"), right.pop("expires_at"))
        self.assertEqual(left, right)
        details = self.stopped(first, second, "selected_admission_mismatch")
        self.assertNotIn("receipt_review", details)
        self.assertEqual(receive.assess(other, second, self.assessor)[0]["reported_amount"], "within_limit")

    def test_message_and_report_must_each_cite_the_saved_admission(self):
        # Both deliveries keep the original report bytes and its correct reference.
        # Only the admission cited by the completed Message changes.
        for case, base, cited, last_check in (
            ("S6", "S2", "S1", "reported_references"),
            ("S7", "S1", "S2", "retrieved_task"),
        ):
            with self.subTest(case=case):
                start, later = inputs(case)
                original, delivery = inputs(base)
                self.assertEqual(start, original)
                task = json.loads(delivery["completed"])
                other = json.loads(inputs(cited)[1]["completed"])
                metadata(task)["admission_receipt"] = metadata(other)["admission_receipt"]
                self.assertEqual(json.loads(later["completed"]), task)
                self.assertEqual(later["post"], delivery["post"])
                self.assertEqual(later["completed_http"], delivery["completed_http"])
                self.assertEqual(metadata(task)["post_execution_receipt"]["digest"],
                                 digest(json.loads(later["post"])))

                details = self.stopped(start, later, "selected_admission_mismatch")
                self.assertEqual(details["checked"][-1], last_check)
                self.assertNotIn("receipt_review", details)

    def test_only_changing_the_client_choice_can_block_the_original_exchange(self):
        other = json.loads(inputs("S3")[0]["choice"])
        for key, value, reason in (
            ("selected_admission", other["selected_admission"], "reference_mismatch"),
            ("issued_message_id", "issued-18", "reference_mismatch"),
            ("task_id", "purchase-18", "task_mismatch"),
            ("context_id", "order-18", "context_mismatch"),
        ):
            with self.subTest(key=key):
                start, later = inputs()
                choice = json.loads(start["choice"])
                choice[key] = value
                start["choice"] = raw(choice)
                details = self.stopped(start, later, reason)
                self.assertNotIn("selection", details)

    def test_message_ids_match_the_configured_request_and_saved_issuance(self):
        start, later = inputs()
        send = json.loads(start["send"])
        send["message"]["messageId"] = "ask-18"
        self.stopped(dict(start, send=raw(send)), later, "unsupported_exchange")
        task = issued(start)
        message(task)["messageId"] = "issued-18"
        self.stopped(dict(start, issued=raw({"task": task})), later, "reference_mismatch")

    def test_originals_match_the_published_request_binding_example(self):
        base = HERE.parent / "request-binding/receiver-selection"
        start, _ = inputs()
        for key, name in (("request", "admission-request"), ("admission", "admission-receipt"),
                          ("original", "original"), ("effective", "effective")):
            self.assertEqual(start[key], (base / "deliveries/A" / (name + ".json")).read_bytes())
        self.assertEqual(inputs("A2")[0]["request"], (base / "receiver/A-earlier-expiry.json").read_bytes())

    def test_sender_builds_the_recorded_messages_from_the_three_artifacts(self):
        start, later = inputs()
        artifacts = (start["request"], start["admission"], later["post"])
        generated = capture.envelopes(*map(json.loads, artifacts))
        self.assertEqual(tuple(map(capture.body, generated)), (start["send"], start["issued"], later["completed"]))

    def test_file_roles_must_agree_with_the_admission_even_when_both_files_resolve(self):
        start, later = inputs()
        choice = json.loads(start["choice"])
        hashes = choice["stored_sha256"]
        start["original"], start["effective"] = start["effective"], start["original"]
        hashes["original"], hashes["effective"] = hashes["effective"], hashes["original"]
        start["choice"] = raw(choice)
        self.stopped(start, later, "request_mismatch")

    def test_both_envelopes_are_recognized_before_reconstructing_a_choice(self):
        start, later = inputs("S4")
        later["completed"] = inputs("W2")[1]["completed"]
        self.stopped(start, later, "placement_conflict")

    def test_report_cannot_predate_its_own_completion(self):
        _, later = inputs()
        report = json.loads(later["post"])
        report["issued_at"] = report["execution"]["started_at"]
        deliver(later, report)
        with self.assertRaisesRegex(receive.Stop, "invalid_input"):
            self.resume(later)

    def test_report_time_can_rule_out_a_match_before_the_bytes_arrive(self):
        # R was issued at 00:00:01Z. Compare instants, including an equal boundary.
        for stamp, reason in (("2026-11-12T01:00:00.999999+01:00", "invalid_input"),
                              ("2026-11-11T19:00:01-05:00", "awaiting_receipt")):
            with self.subTest(stamp=stamp):
                start, later = inputs()
                report = json.loads(later["post"])
                report["issued_at"] = stamp
                report["execution"].update(started_at=stamp, finished_at=stamp)
                deliver(later, report)
                self.stopped(start, dict(later, post=None), reason)
                if reason == "invalid_input":
                    self.stopped(start, later, reason)
                else:
                    self.assertEqual(self.resume(later)[0]["reported_amount"], "within_limit")

    def test_resume_with_the_same_selection_and_new_report_only(self):
        _, waiting = inputs("P1")
        _, delivered = inputs("P2")
        self.assertEqual(waiting, {**delivered, "post": None})
        with self.assertRaisesRegex(receive.Stop, "awaiting_receipt"):
            self.resume(waiting)
        self.assertTrue(self.resume(delivered)[0]["same_as_requested_amount"])
        self.assertEqual(self.saved.admission, inputs()[0]["admission"])

    def test_unusable_admission_takes_precedence_over_waiting(self):
        for change in ("denied", "fresh", "verifier", "runtime", "bad_time"):
            with self.subTest(change=change):
                start, later = inputs("P1")
                receipt = json.loads(start["admission"])
                if change == "denied":
                    receipt["decision"]["outcome"] = "deny"
                elif change == "fresh":
                    receipt["attenuation"].update(require_new_permit=True, mode="require_new_permit")
                elif change == "verifier":
                    receipt["verifier"]["id"] = "did:web:another.example"
                elif change == "runtime":
                    receipt["subject"]["runtime"] = "spiffe://another.example/agent"
                else:
                    receipt["expires_at"] = "invalid"
                replace_saved(start, receipt)
                reason = "invalid_input" if change == "bad_time" else "admission_unusable"
                self.stopped(start, later, reason)

    def test_immediate_completion_cannot_supply_a_missing_selection(self):
        start, later = inputs("S4")
        start["issued"] = raw({"task": json.loads(later["completed"])})
        self.stopped(start, later, "no_selection")
        # The first Task is already complete. A subsequent GET is irrelevant.
        later["completed_http"] = raw({"status": 500})
        self.stopped(start, later, "no_selection")

    def test_later_copy_never_replaces_the_saved_admission(self):
        start, later = inputs()
        later["admission"] = start["admission"] + b" "
        result, details = receive.assess(start, later, self.assessor)
        self.assertEqual(result["reported_amount"], "within_limit")
        hashes = details["input_sha256"]
        self.assertNotEqual(hashes["start"]["admission"], hashes["delivery"]["admission"])
        self.assertEqual(hashes["start"]["admission"], self.saved.choice["stored_sha256"]["admission"])

    def test_reconstructs_only_the_cap_and_checks_exact_originals(self):
        for changed in ("original", "effective", "other_order"):
            start, later = inputs()
            key = "effective" if changed == "other_order" else changed
            if changed == "other_order":
                operation = json.loads(start[key])
                operation["payload"]["order_id"] = "other"
                start[key] = raw(operation)
                receipt = json.loads(start["admission"])
                receipt["request_binding"]["effective_ref"] = receive.binding.reference(start[key])
                receipt["attenuation"]["effective_request_hash"] = "sha-256:" + digest(operation)["value"]
                receipt["request"]["action_binding"]["digest"] = digest(operation)
                replace_saved(start, receipt)
            else:
                start[key] += b" "
            choice = json.loads(start["choice"])
            choice["stored_sha256"][key] = hashlib.sha256(start[key]).hexdigest()
            start["choice"] = raw(choice)
            self.stopped(start, later, "request_mismatch")

    def test_later_reference_must_match_even_when_its_report_agrees(self):
        _, later = inputs()
        alternate = json.loads(self.saved.admission)
        alternate["policy"]["policy_version"] = "2"
        report = json.loads(later["post"])
        report["admission"]["digest"] = digest(alternate)
        deliver(later, report)
        with self.assertRaisesRegex(receive.Stop, "selected_admission_mismatch"):
            self.resume(later)
        task = json.loads(later["completed"])
        metadata(task)["admission_receipt"]["digest"] = digest(alternate)
        later["completed"] = raw(task)
        with self.assertRaisesRegex(receive.Stop, "selected_admission_mismatch"):
            self.resume(later)

    def test_reference_errors_cannot_become_waiting(self):
        for key, value in (("media_type", "application/json"), ("uri", "https://localhost/untrusted"),
                           ("type", "admission_request")):
            _, later = inputs("P1")
            task = json.loads(later["completed"])
            metadata(task)["post_execution_receipt"][key] = value
            later["completed"] = raw(task)
            with self.assertRaisesRegex(receive.Stop, "reference_mismatch"):
                self.resume(later)
        _, later = inputs("P1")
        task = json.loads(later["completed"])
        metadata(task)["admission_receipt"]["uri"] += "-other"
        later["completed"] = raw(task)
        with self.assertRaisesRegex(receive.Stop, "selected_admission_mismatch"):
            self.resume(later)

    def test_missing_and_malformed_message_references_are_distinct(self):
        for source, kind in (("send", receive.REQUEST), ("issued", receive.ADMISSION),
                             ("completed", receive.ADMISSION), ("completed", receive.POST)):
            for fault in ("absent", "null", "incomplete", "bad_digest", "bad_uri", "extra"):
                with self.subTest(source=source, kind=kind, fault=fault):
                    start, later = inputs("P1")
                    group = later if source == "completed" else start
                    doc = json.loads(group[source])
                    data = (doc["message"]["metadata"][U] if source == "send"
                            else metadata(doc["task"] if source == "issued" else doc))
                    if fault == "absent":
                        del data[kind]
                    elif fault == "null":
                        data[kind] = None
                    elif fault == "incomplete":
                        del data[kind]["type"]
                    elif fault == "bad_digest":
                        data[kind]["digest"]["value"] = "1" * 64 + "\n"
                    elif fault == "bad_uri":
                        data[kind]["uri"] = "urn:bad%"
                    else:
                        data[kind]["extra"] = True
                    group[source] = raw(doc)
                    self.stopped(start, later, "reference_missing" if fault == "absent" else "invalid_input")

    def test_bad_transaction_is_not_another_transaction(self):
        for source in ("send", "issued", "completed", "post"):
            for value in (None, 123, " ", "another"):
                with self.subTest(source=source, value=value):
                    start, later = inputs("S1" if source == "post" else "P1")
                    group = later if source in ("completed", "post") else start
                    doc = json.loads(group[source])
                    if source == "post":
                        data = doc["execution"]
                    elif source == "send":
                        data = doc["message"]["metadata"][U]
                    else:
                        data = metadata(doc["task"] if source == "issued" else doc)
                    if value is None:
                        del data["transaction_id"]
                    else:
                        data["transaction_id"] = value
                    if source == "post":
                        deliver(later, doc)
                    else:
                        group[source] = raw(doc)
                    self.stopped(start, later, "transaction_mismatch" if value == "another" else "invalid_input")

    def test_initial_ids_precede_retrieval_and_notice_errors(self):
        start, later = inputs("P1")
        task, done = issued(start), json.loads(later["completed"])
        task["contextId"] = message(task)["contextId"] = "another"
        metadata(done)["transaction_id"] = "elsewhere"
        del metadata(done)[receive.POST]
        later["completed"] = raw(done)
        self.stopped(dict(start, issued=raw({"task": task})), later, "context_mismatch")
        self.stopped(start, later, "transaction_mismatch")
        del metadata(done)["transaction_id"]
        self.stopped(start, dict(later, completed=raw(done)), "invalid_input")

    def test_report_link_shape_precedes_comparison_with_the_choice(self):
        for key, value, reason in (("uri", "bad%", "invalid_input"),
                                   ("digest", None, "invalid_input"),
                                   ("receipt_id", 41, "invalid_input"),
                                   ("receipt_id", "another", "selected_admission_mismatch")):
            with self.subTest(key=key, value=value):
                _, later = inputs()
                report = json.loads(later["post"])
                report["admission"][key] = value
                deliver(later, report)
                with self.assertRaisesRegex(receive.Stop, reason):
                    self.resume(later)

    def test_notice_checks_reference_presence_then_admission_then_report(self):
        _, later = inputs("P6")
        notice = json.loads(later["completed"])
        data = metadata(notice)
        for reason in ("selected_admission_mismatch", "reference_missing", "invalid_input"):
            with self.subTest(reason=reason):
                if reason == "selected_admission_mismatch":
                    data[receive.POST] = None
                elif reason == "reference_missing":
                    del data[receive.POST]
                else:
                    data[receive.POST] = data[receive.ADMISSION] = None
                with self.assertRaisesRegex(receive.Stop, reason):
                    self.resume(dict(later, completed=raw(notice)))

    def test_malformed_selection_digest_blocks_adoption(self):
        start, later = inputs()
        choice = json.loads(start["choice"])
        choice["selected_admission"] = None
        self.stopped(dict(start, choice=raw(choice)), later, "invalid_input")

    def test_moved_metadata_and_competing_metadata_have_different_reasons(self):
        for source in ("issued", "completed"):
            for destination in ("task", "part", "artifact", "history"):
                for moved in (True, False):
                    with self.subTest(source=source, destination=destination, moved=moved):
                        start, later = inputs("P1")
                        task = issued(start) if source == "issued" else json.loads(later["completed"])
                        msg = message(task)
                        other = {"metadata": copy.deepcopy(msg["metadata"])}
                        if destination == "task":
                            task.update(other)
                        elif destination == "part":
                            msg["parts"][0].update(other)
                        elif destination == "artifact":
                            task["artifacts"] = [dict(other, artifactId="file", parts=[{"text": "file"}])]
                        else:
                            task["history"] = [dict(msg, messageId="prior")]
                        if moved:
                            del msg["metadata"][U]
                        if source == "issued":
                            start["issued"] = raw({"task": task})
                        else:
                            later["completed"] = raw(task)
                        self.stopped(start, later, "unsupported_exchange" if moved else "placement_conflict")

    def test_missing_admission_policy_and_missing_report_id(self):
        start, later = inputs("P1")
        receipt = json.loads(start["admission"])
        del receipt["policy"]
        replace_saved(start, receipt)
        self.stopped(start, later, "admission_unusable")
        start, later = inputs()
        post = json.loads(later["post"])
        del post["receipt_id"]
        deliver(later, post)
        self.stopped(start, later, "invalid_input")

    def test_reported_price_uses_decimal_equality_and_execution_cannot_start_early(self):
        start, later = inputs()
        post = json.loads(later["post"])
        post["result"]["side_effects"][0]["amount"]["value"] = "24.5"
        deliver(later, post)
        self.assertEqual(self.resume(later)[0], {"reported_amount": "within_limit", "first_stop": None,
                                                 "same_as_requested_amount": True})
        post = json.loads(inputs()[1]["post"])
        post["execution"]["started_at"] = "2026-11-12T00:00:00Z"
        deliver(later, post)
        self.stopped(start, later, "linkage_mismatch")

    def test_execution_at_expiry_and_reports_after_expiry(self):
        _, later = inputs()
        report = json.loads(later["post"])
        report["issued_at"] = "2026-11-13T00:00:00Z"
        for end, ok in (("00:00:03", True), ("00:05:00", True), ("00:05:00.000001", False)):
            report["execution"]["finished_at"] = "2026-11-12T" + end + "Z"
            deliver(later, report)
            if ok:
                self.assertEqual(self.resume(later)[0]["reported_amount"], "within_limit")
            else:
                with self.assertRaisesRegex(receive.Stop, "linkage_mismatch"):
                    self.resume(later)

    def test_keep_all_linkage_reasons_but_withhold_the_amount(self):
        details = self.stopped(*inputs("M5"), "linkage_mismatch")
        self.assertEqual(details["receipt_review"]["native_result"]["core_result"]["reason_codes"],
                         ["POST_EXEC_ADMISSION_EXPIRED", "POST_EXEC_EFFECTIVE_CONSTRAINTS_EXCEEDED"])
        self.assertNotIn("amounts", details)
        _, later = inputs()
        report = json.loads(later["post"])
        del report["execution"]["effective_request_hash"]
        deliver(later, report)
        with self.assertRaisesRegex(receive.Stop, "invalid_input"):
            self.resume(later)

    def test_constraints_do_not_alone_identify_a_comparable_amount(self):
        for condition in ("wrong_tool", "policy", "currency", "multiple", "number", "precision", "missing"):
            with self.subTest(condition=condition):
                _, later = inputs()
                report = json.loads(later["post"])
                effects = report["result"]["side_effects"]
                if condition == "wrong_tool":
                    effects[0]["tool"] = "different.tool"
                elif condition == "policy":
                    report["result"]["policy_violations"].append("other")
                elif condition == "currency":
                    effects[0]["amount"]["currency"] = "EUR"
                elif condition == "multiple":
                    effects.append(copy.deepcopy(effects[0]))
                elif condition == "missing":
                    del effects[0]["amount"]
                else:
                    effects[0]["amount"]["value"] = 24 if condition == "number" else "24.500000000"
                deliver(later, report)
                reason = "invalid_input" if condition in ("number", "precision") else "amount_not_comparable"
                with self.assertRaisesRegex(receive.Stop, reason):
                    self.resume(later)

    def test_unrecognized_or_contradictory_api_results_cannot_classify_a_purchase(self):
        _, delivery = inputs()
        report = json.loads(delivery["post"])
        _, details = self.resume(delivery)
        result = details["receipt_review"]["native_result"]
        for reasons in ([receive.CONSTRAINT], ["UNKNOWN", receive.CONSTRAINT], []):
            injected = dict(result, core_result={"outcome": "failed", "reason_codes": reasons},
                            record_linkage="mismatch")
            with self.assertRaisesRegex(receive.Stop, "inconsistent_result"):
                receive.compare_purchase(self.saved.effective, report, injected, {})
        report["result"]["side_effects"][0]["amount"]["value"] = "30.00"
        with self.assertRaisesRegex(receive.Stop, "inconsistent_result"):
            receive.compare_purchase(self.saved.effective, report, result, {})

    def test_each_identity_can_stop_an_otherwise_consistent_report(self):
        for outer, nested, field, reason in (
            ("id", "taskId", "a2a_task_id", "task_mismatch"),
            ("contextId", "contextId", "a2a_context_id", "context_mismatch"),
        ):
            for target in ("issued", "completed"):
                for inside in (True, False):
                    start, later = inputs()
                    task = issued(start) if target == "issued" else json.loads(later["completed"])
                    if inside:
                        del message(task)[nested]
                    else:
                        task[outer] = "different"
                    if target == "issued":
                        start["issued"] = raw({"task": task})
                    else:
                        later["completed"] = raw(task)
                    self.stopped(start, later, reason)
            _, later = inputs()
            post = json.loads(later["post"])
            del post["execution"][field]
            deliver(later, post)
            with self.assertRaisesRegex(receive.Stop, reason):
                self.resume(later)
        post = json.loads(inputs()[1]["post"])
        post["execution"]["transaction_id"] = "other"
        deliver(later, post)
        with self.assertRaisesRegex(receive.Stop, "transaction_mismatch"):
            self.resume(later)

    def test_no_history_or_artifact_can_supply_a_competing_issuance(self):
        for case in ("same-id", "other-id", "part", "artifact", "duplicated-message"):
            _, later = inputs()
            task = json.loads(later["completed"])
            other = copy.deepcopy(self.initial.message)
            if case == "same-id":
                other["parts"][0]["text"] = "changed"
                task["history"] = [other]
            elif case == "other-id":
                other["messageId"] = "another"
                task["history"] = [other]
            elif case == "part":
                message(task)["parts"][0]["metadata"] = other["metadata"]
            elif case == "artifact":
                task["artifacts"] = [{"artifactId": "other", "metadata": other["metadata"]}]
            else:
                message(task)["messageId"] = other["messageId"]
            later["completed"] = raw(task)
            with self.assertRaisesRegex(receive.Stop, "placement_conflict"):
                self.resume(later)

    def test_history_cannot_reassign_a_message_id(self):
        start, later = inputs()
        first = issued(start)
        repeated = {"role": "ROLE_AGENT", "messageId": message(json.loads(later["completed"]))["messageId"],
                    "parts": [{"text": "Unrelated notice."}]}
        first["history"] = [repeated]
        start["issued"] = raw({"task": first})
        self.stopped(start, later, "placement_conflict")
        repeated["messageId"] = "status-17"
        first["history"].append(dict(repeated, parts=[{"text": "Changed notice."}]))
        start["issued"] = raw({"task": first})
        self.stopped(start, later, "placement_conflict")

    def test_optional_execution_binding_must_also_identify_the_effective_operation(self):
        start, later = inputs()
        post = json.loads(later["post"])
        action = json.loads(start["admission"])["request"]["action_binding"]
        post["execution"]["action_binding"] = action
        deliver(later, post)
        self.assertEqual(self.resume(later)[0]["reported_amount"], "within_limit")
        action["digest"] = digest(json.loads(start["original"]))
        deliver(later, post)
        details = self.stopped(start, later, "linkage_mismatch")
        self.assertEqual(details["receipt_review"]["native_result"]["record_linkage"], "matched")
        self.assertNotIn("amounts", details)

    def test_transport_contract_must_be_present(self):
        for change in ("no-request", "other-uri", "omitted", "wrong-phase", "submitted", "immediate", "card"):
            start, later = inputs()
            task = issued(start)
            if change == "no-request":
                http = json.loads(start["issued_http"])
                del http["request_headers"]["A2A-Extensions"]
                start["issued_http"] = raw(http)
            elif change == "other-uri":
                http = json.loads(later["completed_http"])
                http["response_headers"]["A2A-Extensions"] = "urn:other"
                later["completed_http"] = raw(http)
            elif change == "omitted":
                del message(task)["extensions"]
            elif change == "wrong-phase":
                metadata(task)["phase"] = exchange.REPORT
            elif change == "card":
                card = json.loads(start["card"])
                card["capabilities"]["extensions"][0]["uri"] = "urn:other"
                start["card"] = raw(card)
            else:
                task["status"]["state"] = "TASK_STATE_SUBMITTED" if change == "submitted" else "TASK_STATE_COMPLETED"
            start["issued"] = raw({"task": task})
            self.stopped(start, later, "unsupported_exchange")

    def test_omitted_a2a_options_and_malformed_values_are_different(self):
        for field in ("params", "configuration", "issued_message", "completed_message", "metadata"):
            for omitted in (True, False):
                with self.subTest(field=field, omitted=omitted):
                    start, later = inputs()
                    card, send = json.loads(start["card"]), json.loads(start["send"])
                    first, last = issued(start), json.loads(later["completed"])
                    owner, key = {
                        "params": (card["capabilities"]["extensions"][0], "params"),
                        "configuration": (send, "configuration"),
                        "issued_message": (first["status"], "message"),
                        "completed_message": (last["status"], "message"),
                        "metadata": (message(last), "metadata"),
                    }[field]
                    if omitted:
                        del owner[key]
                    else:
                        owner[key] = []
                    start.update(card=raw(card), send=raw(send), issued=raw({"task": first}))
                    later["completed"] = raw(last)
                    self.stopped(start, later, "unsupported_exchange" if omitted else "invalid_input")

    def test_recorded_path_must_be_present_before_reconstructing_a_choice(self):
        for case in ("S1", "S4", "D2"):
            for path in (None, 123, " "):
                with self.subTest(case=case, path=path):
                    start, later = inputs(case)
                    http = json.loads(later["completed_http"])
                    if path is None:
                        del http["path"]
                    else:
                        http["path"] = path
                    later["completed_http"] = raw(http)
                    details = self.stopped(start, later, "invalid_input")
                    self.assertEqual(details["checked"], [])
        start, later = inputs()
        http = json.loads(later["completed_http"])
        http["path"] = "/other" + http["path"]
        later["completed_http"] = raw(http)
        self.stopped(start, later, "task_mismatch")

    def test_same_url_does_not_identify_another_tenant(self):
        for target in ("interface", "send", "both"):
            with self.subTest(target=target):
                start, later = inputs()
                card, send = json.loads(start["card"]), json.loads(start["send"])
                if target != "send":
                    card["supportedInterfaces"][0]["tenant"] = "receiver-a"
                if target != "interface":
                    send["tenant"] = "receiver-b"
                start.update(card=raw(card), send=raw(send))
                self.stopped(start, later, "unsupported_exchange")

    def test_other_routes_and_optional_extensions_can_coexist(self):
        start, later = inputs()
        card = json.loads(start["card"])
        routes = card["supportedInterfaces"]
        routes.insert(0, dict(routes[0], tenant="other"))
        other = {"uri": "urn:example:additional", "required": False}
        card["capabilities"]["extensions"].append(other)
        start["card"] = raw(card)
        result, _ = receive.assess(start, later, self.assessor)
        self.assertEqual(result["reported_amount"], "within_limit")
        other["required"] = True
        start["card"] = raw(card)
        self.stopped(start, later, "unsupported_exchange")

    def test_response_version_can_be_absent_but_cannot_contradict_the_request(self):
        for key in ("issued_http", "completed_http"):
            with self.subTest(key=key):
                start, later = inputs("M3")
                records = start if key in start else later
                http = json.loads(records[key])
                http["response_headers"]["a2a-version"] = "0.3"
                records[key] = raw(http)
                self.stopped(start, later, "unsupported_exchange")

    def test_wire_fields_cannot_have_two_spellings(self):
        for target in ("card", "interface", "configuration", "ask", "task", "report", "history"):
            with self.subTest(target=target):
                start, later = inputs()
                card, send = json.loads(start["card"]), json.loads(start["send"])
                done = json.loads(later["completed"])
                if target == "card":
                    card["supported_interfaces"] = []
                elif target == "interface":
                    card["supportedInterfaces"][0]["protocol_version"] = "0.3"
                elif target == "configuration":
                    send["configuration"]["return_immediately"] = False
                elif target == "ask":
                    send["message"]["task_id"] = "another-task"
                elif target == "task":
                    done["context_id"] = "another-context"
                elif target == "report":
                    message(done)["task_id"] = "another-task"
                else:
                    done["history"] = [{"messageId": "other", "message_id": "reported-17"}]
                start.update(card=raw(card), send=raw(send))
                later["completed"] = raw(done)
                self.stopped(start, later, "unsupported_exchange")

    def test_missing_get_activation_and_ambiguous_messages(self):
        for name in ("get", "duplicate", "part", "wrong-issuer", "time", "transaction"):
            with self.subTest(name=name):
                _, later = inputs("P1")
                task = json.loads(later["completed"])
                http = json.loads(later["completed_http"])
                if name == "get":
                    del http["request_headers"]["A2A-Extensions"]
                elif name == "duplicate":
                    message(task)["extensions"].append(U)
                elif name == "part":
                    message(task)["parts"][0]["data"] = {}
                elif name == "wrong-issuer":
                    metadata(task)["issuer"] = "did:web:wrong.example"
                elif name == "time":
                    metadata(task)["issued_at"] = "bad-timestamp"
                else:
                    metadata(task)["transaction_id"] = "different"
                later.update(completed=raw(task), completed_http=raw(http))
                reason = {"wrong-issuer": "invalid_input", "time": "invalid_input",
                          "transaction": "transaction_mismatch"}.get(name, "unsupported_exchange")
                with self.assertRaisesRegex(receive.Stop, reason):
                    self.resume(later)

    def test_missing_or_invalid_expiry_cannot_match_an_equally_bad_original(self):
        for expiry in (None, "not-a-time"):
            with self.subTest(expiry=expiry):
                start, later = inputs("P1")
                request, send, choice = (json.loads(start[key]) for key in ("request", "send", "choice"))
                ask = send["message"]["metadata"][U]
                for record in (request, ask):
                    if expiry is None:
                        del record["expires_at"]
                    else:
                        record["expires_at"] = expiry
                ask["admission_request"]["digest"] = digest(request)
                choice["stored_sha256"]["request"] = digest(request)["value"]
                start.update(request=raw(request), send=raw(send), choice=raw(choice))
                details = self.stopped(start, later, "invalid_input")
                self.assertNotIn("admission_review", details)

    def test_good_admission_with_inconsistent_issuing_message(self):
        for key, value in (("decision", "allow"), ("issuer", "did:web:other.example")):
            with self.subTest(key=key):
                start, later = inputs("P1")
                first = issued(start)
                metadata(first)[key] = value
                start["issued"] = raw({"task": first})
                self.stopped(start, later, "invalid_input")

    def test_phase_specific_fields_are_checked_before_waiting(self):
        for change in ("extra_reference", "missing_expiry", "missing_decision", "repeated_decision", "repeated_expiry"):
            with self.subTest(change=change):
                start, later = inputs("P1")
                task, done = issued(start), json.loads(later["completed"])
                if change == "extra_reference":
                    ask = json.loads(start["send"])["message"]["metadata"][U]
                    metadata(task)["admission_request"] = ask["admission_request"]
                elif change == "missing_expiry":
                    del metadata(task)["expires_at"]
                elif change == "missing_decision":
                    del metadata(task)["decision"]
                elif change == "repeated_decision":
                    metadata(done)["decision"] = metadata(task)["decision"]
                else:
                    metadata(done)["expires_at"] = metadata(task)["expires_at"]
                start["issued"] = raw({"task": task})
                later["completed"] = raw(done)
                self.stopped(start, later, "invalid_input")

    def test_optional_metadata_is_checked_without_resolving_uris(self):
        _, later = inputs("P1")
        task = json.loads(later["completed"])
        data = metadata(task)
        data["extensions"] = {"x_debug": {"allow": True}, "urn:example:trace": {}}
        later["completed"] = raw(task)
        with self.assertRaisesRegex(receive.Stop, "awaiting_receipt"):
            self.resume(later)
        for field, value in (("extensions", {"unqualified": 1}),
                             ("policy_snapshot", dict(data["admission_receipt"], uri="urn:bad%"))):
            with self.subTest(field=field):
                changed = copy.deepcopy(task)
                metadata(changed)[field] = value
                later["completed"] = raw(changed)
                with self.assertRaisesRegex(receive.Stop, "invalid_input"):
                    self.resume(later)

    def test_reject_ambiguous_or_oversized_inputs(self):
        for value in (b'{"v":0,"v":0}', b'{"v":1.0}', b'{"v":NaN}', b'{"v":"\\uD800"}',
                      b'{"v":9007199254740992}', b'{"v":' + b'['*65 + b']'*65 + b'}',
                      b'{"v":"\xff"}', b' ' * (2 * 1024 * 1024) + b'{}'):
            with self.assertRaisesRegex(receive.Stop, "invalid_input"):
                receive.document(value)
        self.assertEqual(receive.content(receive.document('{"x":"é"}'.encode())),
                         receive.content(receive.document(b'{"x":"\\u00e9"}')))

    def test_source_errors_are_not_evidence_results(self):
        with tempfile.TemporaryDirectory() as folder:
            assessor = receive.RecipientAssessor(expected_api_contract=receive.API, source_root=folder)
            with self.assertRaises(receive.AssessmentError) as error:
                receive.assess(*inputs(), assessor)
            self.assertIn(error.exception.code, {"SOURCE_UNAVAILABLE", "SOURCE_MISMATCH"})


class ComparisonTests(unittest.TestCase):
    def test_fixed_transaction_pending_and_three_digit_controls(self):
        for case, reason in (("T4", "transaction_mismatch"), ("M7", None),
                             ("P6", "selected_admission_mismatch")):
            with self.subTest(case=case):
                start, later = inputs("S7" if case == "P6" else "S1")
                if case == "P6":
                    later["post"] = None
                else:
                    post = json.loads(later["post"])
                    if case == "T4":
                        post["execution"]["transaction_id"] = "op-year-end-demo-B"
                    else:
                        post["result"]["side_effects"][0]["amount"]["value"] = "100"
                    deliver(later, post)
                actual, delivery = inputs(case)
                self.assertEqual(actual, start)
                self.assertEqual(delivery["completed_http"], later["completed_http"])
                for name in ("completed", "post"):
                    self.assertEqual(json.loads(delivery[name]) if delivery[name] else None,
                                     json.loads(later[name]) if later[name] else None)
                expected = json.loads(FILES["expected.json"])
                self.assertEqual(expected["cases"][case], {
                    "first_stop": reason, "reported_amount": "not_assessed" if reason else "over_limit",
                    "same_as_requested_amount": None if reason else False})
                wrong = copy.deepcopy(expected)
                if case == "M7":
                    wrong["cases"][case]["reported_amount"] = "within_limit"
                else:
                    wrong["cases"][case] = wrong["cases"]["P1" if case == "P6" else "S1"]
                with self.assertRaisesRegex(ValueError, f"^{case}:"):
                    check.compare(raw(wrong), expected)

    def test_fixed_controls_change_only_one_input_field(self):
        start, _ = inputs("S1")
        choice = json.loads(start["choice"])
        choice["selected_admission"] = json.loads(inputs("S3")[0]["choice"])["selected_admission"]
        card = json.loads(start["card"])
        card["supportedInterfaces"][0]["tenant"] = "other"
        _, pending = inputs("P1")
        self.assertIsNone(pending["post"])
        notice = json.loads(pending["completed"])
        metadata(notice)["issued_at"] = "2026-11-12T00:00:00Z"

        for case, base, field, changed in (
            ("S5", "S1", "choice", choice),
            ("W3", "S1", "card", card),
            ("P5", "P1", "completed", notice),
        ):
            with self.subTest(case=case):
                actual = inputs(case)
                expected = inputs(base)
                for part, original in zip(actual, expected):
                    if field in original:
                        self.assertEqual(json.loads(part[field]), changed)
                        original[field] = part[field]
                self.assertEqual(actual, expected)

    def test_compare_rejects_reusing_the_baseline_decision_for_each_control(self):
        expected = json.loads(FILES["expected.json"])
        for case, base in (("S5", "S1"), ("S6", "S1"), ("S7", "S1"),
                           ("W3", "S1"), ("P5", "P1")):
            with self.subTest(case=case):
                actual = copy.deepcopy(expected)
                actual["cases"][case] = actual["cases"][base]
                with self.assertRaisesRegex(ValueError, f"^{case}:"):
                    check.compare(raw(actual), expected)

    def test_check_exchange_uses_receiver_inputs_and_allows_normal_header_variation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            command = [sys.executable, "-IB", str(HERE / "check.py"), "--check-exchange", folder]
            start, later = inputs()
            card = json.loads(start["card"])
            del card["capabilities"]["extensions"][0]["required"]
            start["card"] = raw(card)
            http = json.loads(later["completed_http"])
            http["request_headers"] = {k.lower(): v for k, v in http["request_headers"].items()}
            http["response_headers"]["Content-Type"] += "; charset=UTF-8"
            later["completed_http"] = raw(http)
            for key in (*check.ISSUANCE, *check.RETRIEVAL):
                (root / (key.replace("_", "-") + ".json")).write_bytes({**start, **later}[key])
            proc = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["result"]["same_as_requested_amount"])
            for key, original in {**inputs("S3")[0], **inputs("S3")[1]}.items():
                (root / (key.replace("_", "-") + ".json")).write_bytes(original)
            proc = subprocess.run(command, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("reference_mismatch", proc.stderr)

    def test_only_absent_post_is_pending_in_a_recording(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            start, later = inputs("P1")
            for key, data in {**start, **later}.items():
                if data is not None:
                    (root / (key.replace("_", "-") + ".json")).write_bytes(data)
            self.assertEqual(check.recording(root), (start, later))
            (root / "post.json").write_bytes(b"")
            self.assertEqual(check.recording(root)[1]["post"], b"")
            (root / "choice.json").unlink()
            with self.assertRaises(ValueError):
                check.recording(root)

    def test_wrong_values_and_wrong_sets_fail(self):
        expected = json.loads(FILES["expected.json"])
        for mutation in ("integer", "missing", "extra", "omitted", "wrong", "version", "duplicate"):
            actual = copy.deepcopy(expected)
            row = actual["cases"]["S1"]
            if mutation == "integer":
                row["same_as_requested_amount"] = 1
            if mutation == "missing":
                del actual["cases"]["P1"]
            if mutation == "extra":
                actual["cases"]["extra"] = row
            if mutation == "omitted":
                del row["first_stop"]
            if mutation == "wrong":
                row["reported_amount"] = "unknown"
            if mutation == "version":
                actual["vector_set"] = "another"
            data = raw(actual)
            if mutation == "duplicate":
                data = data.replace(b'"S1":', b'"S1":{},"S1":')
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                check.compare(data, expected)

    def test_detached_comparison_needs_no_evaluator_and_detects_a_changed_input(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            for name in [*FILES, "check.py", "SHA256SUMS"]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(HERE / name, root / name)
            command = [sys.executable, "-IBS", str(root / "check.py"), "--compare", str(root / "expected.json")]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            (root / "fixtures/receiver/choice.json").write_bytes(b"{}")
            proc = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("changed input", proc.stderr)


if __name__ == "__main__":
    unittest.main()
