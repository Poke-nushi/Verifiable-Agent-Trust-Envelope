"""Check hash-match expectations in VATE's current conformance corpora."""

from copy import deepcopy
from pathlib import Path
import unittest

if __spec__ and __spec__.parent:
    from . import vate_conformance as runner
else:
    import vate_conformance as runner


CONFORMANCE = Path(__file__).resolve().parents[1] / "conformance"
CURRENT_CORPORA = ("al2-vate-v0.3", "request-binding-v1")
MATCH = "EFFECTIVE_REQUEST_HASH_MATCH"
POST_PATH = "execution.effective_request_hash"


def hash_match_problem(case, admission, post):
    """Check the selected fields independently of the runner's success reasons."""
    if admission is None or post is None:
        return "both receipt artifacts are required"
    admission_path = {
        "allow": "request.input_hash",
        "attenuate": "attenuation.effective_request_hash",
    }.get(runner.actual_decision(admission))
    if admission_path is None:
        return "no effective request hash for this admission decision"

    checks = case.get("linkage_checks", [])
    if not any(
        check["kind"] == "effective_request_hash"
        and check["admission_path"] == admission_path
        and check["post_execution_path"] == POST_PATH
        and check["expect_match"] is True
        for check in checks
    ):
        return f"expected an effective_request_hash match check from {admission_path} to {POST_PATH}"

    digests = [check for check in checks if check["kind"] == "admission_digest"]
    if not digests:
        return "expected an explicit admission_digest check"
    for check in digests:
        source, error = runner.read_case_artifact(case, check.get("artifact", "admission_receipt"))
        if (error or check["post_execution_path"] != "admission.digest" or check["expect_match"] is not True
                or runner.canonical_bytes(source) != runner.canonical_bytes(admission)):
            return "expected an admission_digest match check against the selected admission"
    block = post.get("admission")
    if not isinstance(block, dict) or not runner.digest_descriptors_match(block.get("digest"), runner.digest_descriptor(admission)):
        return "admission.digest differs from the selected admission"

    expected = runner.admitted_effective_request_hash(admission)
    execution = post.get("execution")
    reported = execution.get("effective_request_hash") if isinstance(execution, dict) else None
    if not runner.is_profile_hash(expected):
        return f"missing or invalid admission {admission_path}"
    if not runner.is_profile_hash(reported):
        return f"missing or invalid post-execution {POST_PATH}"
    if expected != reported:
        return f"{admission_path} and {POST_PATH} differ"
    return None


class LinkageHashCoverageTests(unittest.TestCase):
    def check_pair(self, case, admission, post):
        self.assertIsNone(hash_match_problem(case, admission, post))
        codes = runner.actual_linkage_reason_codes(case, admission, post)
        self.assertIn(MATCH, codes)
        self.assertIn("ADMISSION_RECEIPT_LINKED", codes)

        # A one-digit change keeps the hash well formed and isolates the comparison.
        changed = deepcopy(post)
        value = changed["execution"]["effective_request_hash"]
        changed["execution"]["effective_request_hash"] = value[:-1] + ("1" if value[-1] == "0" else "0")
        self.assertNotIn(MATCH, runner.actual_linkage_reason_codes(case, admission, changed))

    def test_current_corpora_are_covered(self):
        discovered = {path.parent.name for path in CONFORMANCE.glob("*/cases") if path.is_dir()}
        # AL2 v0.2 is a historical snapshot with its own case format.
        self.assertEqual(
            discovered - {"al2-vate-v0.2"}, set(CURRENT_CORPORA),
            "Classify each conformance/*/cases directory as current or historical",
        )

    def test_shipped_hash_match_expectations(self):
        checked = []
        for name in CURRENT_CORPORA:
            records, failures = runner.load_corpus_case_records(CONFORMANCE / name)
            self.assertEqual(failures, [])
            for path, case in records:
                expected = case["expected"]["reason_codes"]
                if case["category"] != "linkage" or not {MATCH, "ADMISSION_RECEIPT_LINKED"}.intersection(expected):
                    continue
                checked.append(path)
                with self.subTest(corpus=name, case=path.stem):
                    self.check_pair(case, runner.load_artifact(case, "admission_receipt"),
                                    runner.load_artifact(case, "post_execution_receipt"))
        self.assertTrue(checked, f"no shipped linkage case expects {MATCH}")

    def al2_pair(self):
        case = runner.read_json(CONFORMANCE / "al2-vate-v0.3/cases/post-execution-linkage-success.json")
        admission = runner.load_artifact(case, "admission_receipt")
        post = runner.load_artifact(case, "post_execution_receipt")
        self.assertIsNone(hash_match_problem(case, admission, post))
        return case, admission, post

    def test_other_selected_checks_do_not_cover_the_hash(self):
        case, admission, post = self.al2_pair()
        case["linkage_checks"] = [c for c in case["linkage_checks"] if c["kind"] != "effective_request_hash"]
        self.assertTrue(case["linkage_checks"])
        self.assertIsNotNone(hash_match_problem(case, admission, post))

    def test_check_must_expect_a_match_at_the_selected_paths(self):
        case, admission, post = self.al2_pair()
        check = next(c for c in case["linkage_checks"] if c["kind"] == "effective_request_hash")
        for fields in (
            {"admission_path": "request.transaction_id", "post_execution_path": "execution.transaction_id"},
            {"admission_path": "request.input_hash"},
            {"post_execution_path": "result.output_hash"},
            {"expect_match": False},
        ):
            with self.subTest(fields=fields):
                selected = dict(case, linkage_checks=[{**check, **fields}])
                self.assertIsNotNone(hash_match_problem(selected, admission, post))

    def test_hash_values_must_be_well_formed_and_equal(self):
        case, admission, post = self.al2_pair()
        post["execution"]["effective_request_hash"] = admission["request"]["input_hash"]
        self.assertIsNotNone(hash_match_problem(case, admission, post))
        del post["execution"]["effective_request_hash"]
        self.assertIsNotNone(hash_match_problem(case, admission, post))
        admission["attenuation"]["effective_request_hash"] = "invalid"
        post["execution"]["effective_request_hash"] = "invalid"
        self.assertIsNotNone(hash_match_problem(case, admission, post))

    def test_shipped_case_must_select_the_admission_digest(self):
        case, admission, post = self.al2_pair()
        check = next(c for c in case["linkage_checks"] if c["kind"] == "admission_digest")
        for fields in ({"post_execution_path": "result.output_hash"}, {"artifact": "post_execution_receipt"},
                       {"expect_match": False}):
            with self.subTest(fields=fields):
                edited = deepcopy(case)
                edited["linkage_checks"][case["linkage_checks"].index(check)].update(fields)
                self.assertIn("admission_digest", hash_match_problem(edited, admission, post))
        case["linkage_checks"].remove(check)
        self.assertIn("admission_digest", hash_match_problem(case, admission, post))

    def test_internal_full_check_still_compares_the_hash(self):
        case, admission, post = self.al2_pair()
        del case["linkage_checks"]
        for definition in (case, dict(case, linkage_checks=[])):
            with self.subTest(definition=definition.get("linkage_checks")):
                self.assertIsNotNone(hash_match_problem(definition, admission, post))
                self.assertIn(MATCH, runner.actual_linkage_reason_codes(definition, admission, post))
                changed = deepcopy(post)
                changed["execution"]["effective_request_hash"] = admission["request"]["input_hash"]
                self.assertEqual(runner.actual_linkage_reason_codes(definition, admission, changed),
                                 ["POST_EXEC_LINKAGE_MISMATCH"])


if __name__ == "__main__":
    unittest.main()
