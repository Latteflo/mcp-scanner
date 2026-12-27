"""A control only passes when its checks really ran."""

import pytest

from src.compliance.coverage import framework_coverage
from checks.registry import CHECKS, CheckResult


def results(status, incomplete=False):
    return [CheckResult(c.key, c.title, c.ids, status, "why", [], incomplete) for c in CHECKS]


@pytest.mark.parametrize(
    "outcome, group",
    [(("passed",), "passing"), (("skipped",), "not_tested"),
     (("skipped", True), "not_tested"), (("error", True), "not_tested")],
)
def test_status_of_controls_follows_the_checks(outcome, group):
    for entry in framework_coverage(results(*outcome)).values():
        assert entry[group] > 0
        others = {"passing", "failing", "not_tested"} - {group}
        assert all(entry[o] == 0 for o in others)
        assert entry["score"] == (100 if group == "passing" else None)
        assert entry["total"] == sum(entry[g] for g in ("passing", "failing", "not_tested", "not_covered"))


def test_one_unfinished_check_keeps_a_control_from_passing():
    mixed = results("passed")
    mixed[0].status, mixed[0].incomplete = "error", True
    before, after = framework_coverage(results("passed")), framework_coverage(mixed)
    assert sum(e["passing"] for e in after.values()) < sum(e["passing"] for e in before.values())
