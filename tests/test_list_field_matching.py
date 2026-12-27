"""List-valued event fields must be matched member by member.

Requested by Google AI Studio (gemini-4-hydrogen) in its review of the
2026-12-27 scan finding on ``_match_value``: the function stringified the
actual value, so a rule pointed at a list-valued field (several users,
several command lines, arrays from JSON logs) compared against the Python
repr of the list. That failed closed on exact and startswith matches and
could fail open on repr punctuation such as "', '".
"""

from __future__ import annotations

import unittest

from src.detection_pack import _match_selection, _match_value


class TestListValuedFields(unittest.TestCase):
    def test_exact_match_against_a_list(self):
        self.assertTrue(_match_value(["alice", "bob"], "bob", []))
        self.assertFalse(_match_value(["alice", "bob"], "eve", []))

    def test_startswith_against_a_list(self):
        self.assertTrue(_match_value(["/bin/sh"], "/bin", ["startswith"]))
        self.assertFalse(_match_value(["/bin/sh"], "/usr", ["startswith"]))

    def test_repr_punctuation_is_not_a_match(self):
        self.assertFalse(_match_value(["a", "b"], "', '", ["contains"]))
        self.assertFalse(_match_value(["a", "b"], "[", ["startswith"]))

    def test_numeric_modifier_against_a_list(self):
        self.assertTrue(_match_value([10, 500], 443, ["gt"]))
        self.assertFalse(_match_value([10, 500], 600, ["gt"]))

    def test_all_modifier_against_a_list(self):
        self.assertTrue(_match_selection({"tags|all": ["a", "c"]}, {"tags": ["a", "b", "c"]}))
        self.assertFalse(_match_selection({"tags|all": ["a", "d"]}, {"tags": ["a", "b", "c"]}))

    def test_empty_list_matches_nothing(self):
        self.assertFalse(_match_value([], "anything", []))
        self.assertFalse(_match_selection({"user": "admin"}, {"user": []}))


class TestScalarBehaviourUnchanged(unittest.TestCase):
    def test_case_insensitive_string_match(self):
        self.assertTrue(_match_value("Admin", "admin", []))
        self.assertTrue(_match_value("powershell.exe", "POWERSHELL", ["contains"]))

    def test_numeric_scalars(self):
        self.assertTrue(_match_value(5, 3, ["gt"]))
        self.assertFalse(_match_value(5, 10, ["gt"]))

    def test_boolean_scalars(self):
        self.assertTrue(_match_value(True, True, []))
        self.assertFalse(_match_value(True, False, []))

    def test_exists_modifier_is_unchanged(self):
        self.assertFalse(_match_value(None, True, ["exists"]))
        self.assertTrue(_match_value("x", True, ["exists"]))
        self.assertTrue(_match_value(None, False, ["exists"]))


if __name__ == "__main__":
    unittest.main()
