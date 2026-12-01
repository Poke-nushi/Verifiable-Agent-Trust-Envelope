import copy
import unittest

import check


class SharedBudgetExamplesTests(unittest.TestCase):
    def setUp(self):
        self.inputs = check.load("inputs.json")
        self.expected = check.load("expected-results.json")

    def test_example_a_is_what_admit_and_dispatch_do_now(self):
        self.assertEqual(check.run_example_a(self.inputs), self.expected["example_a"])

    def test_example_b_is_marked_proposed_and_its_arithmetic_holds(self):
        self.assertEqual(self.inputs["example_b"]["status"], "proposed")
        self.assertEqual(self.expected["example_b"]["status"], "proposed")
        self.assertEqual(check.proposed_shared_budget(self.inputs), self.expected["example_b"])

    def test_amounts_are_integer_minor_units(self):
        for order in self.inputs["orders"]:
            self.assertIs(type(order["amount_minor"]), int)
        self.assertEqual(check.minor("24.50"), 2450)
        with self.assertRaises(ValueError):
            check.minor("24.505")

    def test_an_exact_fit_is_admitted_and_one_unit_more_is_not(self):
        inputs = copy.deepcopy(self.inputs)
        inputs["orders"][1]["amount_minor"] = 50
        self.assertEqual(check.proposed_shared_budget(inputs)["available_minor"], 0)
        inputs["orders"][1]["amount_minor"] = 51
        result = check.proposed_shared_budget(inputs)
        self.assertEqual(result["orders"]["B"]["admission"], "refused")
        self.assertEqual(result["available_minor"], 50)

    def test_a_changed_expectation_is_reported(self):
        changed = copy.deepcopy(self.expected["example_b"])
        changed["available_minor"] = 0
        self.assertNotEqual(check.proposed_shared_budget(self.inputs), changed)


if __name__ == "__main__":
    unittest.main()
