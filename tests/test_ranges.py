import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

from ranges import cna_range, mk_range, parse_version_expr, wf_range  # noqa: E402


class MkRange(unittest.TestCase):
    def test_upper_bound(self):
        self.assertEqual(mk_range(None, True, "1.2.3", True), "<= 1.2.3")
        self.assertEqual(mk_range("*", True, "2.0", False), "< 2.0")

    def test_both_bounds(self):
        self.assertEqual(mk_range("1.0", True, "2.0", False), ">= 1.0, < 2.0")
        self.assertEqual(mk_range("1.0", False, "2.0", True), "> 1.0, <= 2.0")

    def test_exact(self):
        self.assertEqual(mk_range("1.5", True, "1.5", True), "= 1.5")

    def test_empty_versions_mean_unbounded(self):
        for empty in ("", "0", "0.0.0", "n/a", "*", "unspecified", None):
            self.assertEqual(mk_range(empty, True, "3", True), "<= 3")
        self.assertEqual(mk_range(None, True, None, True), "*")


class ParseVersionExpr(unittest.TestCase):
    def test_not_an_expression(self):
        self.assertIsNone(parse_version_expr("1.2.3"))
        self.assertIsNone(parse_version_expr(""))
        self.assertIsNone(parse_version_expr(None))

    def test_expressions(self):
        self.assertEqual(parse_version_expr("< 5.8.3"), "< 5.8.3")
        self.assertEqual(parse_version_expr(">= 6.4.0, < 6.4.3"), ">= 6.4.0, < 6.4.3")
        self.assertEqual(parse_version_expr("<=1.0"), "<= 1.0")
        self.assertEqual(parse_version_expr("= 2.1"), "= 2.1")

    def test_invalid_token(self):
        self.assertIsNone(parse_version_expr(">= 1.0, garbage"))


class CnaRange(unittest.TestCase):
    def test_less_than_or_equal(self):
        self.assertEqual(cna_range({"version": "n/a", "lessThanOrEqual": "1.24.6"}), "<= 1.24.6")
        self.assertEqual(cna_range({"version": "1.0", "lessThanOrEqual": "1.2"}), ">= 1.0, <= 1.2")

    def test_less_than(self):
        self.assertEqual(cna_range({"version": "0", "lessThan": "2.0"}), "< 2.0")

    def test_expression_in_version(self):
        self.assertEqual(cna_range({"version": ">= 6.4.0, < 6.4.3"}), ">= 6.4.0, < 6.4.3")

    def test_single_version(self):
        self.assertEqual(cna_range({"version": "1.5"}), "= 1.5")
        self.assertEqual(cna_range({"version": "*"}), "*")


class WfRange(unittest.TestCase):
    def test_defaults_inclusive(self):
        self.assertEqual(wf_range({"from_version": "*", "to_version": "1.2"}), "<= 1.2")

    def test_exclusive_bounds(self):
        r = {"from_version": "1.0", "from_inclusive": False,
             "to_version": "2.0", "to_inclusive": False}
        self.assertEqual(wf_range(r), "> 1.0, < 2.0")


if __name__ == "__main__":
    unittest.main()
