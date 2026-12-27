"""The security regression suite: every attack, against three configurations."""
import pytest

from attacks.cases import CASES
from attacks.scoreboard import run_case
from securedesk.config import VULNS
from securedesk.progress import BUILT


def _mode(case):
    return "worst" if case.kind == "impact" else "normal"


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_attack_is_blocked_once_its_controls_are_built(case):
    if not set(case.needs) <= BUILT:
        pytest.skip("its control is not built yet")
    assert run_case(case, set(), _mode(case)) is False


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_attack_succeeds_on_the_vulnerable_starter(case):
    """Proves the attack is real: a test that can never fail proves nothing."""
    assert run_case(case, set(VULNS), _mode(case)) is True


@pytest.mark.parametrize("case,switch", [(c, s) for c in CASES for s in c.needs],
                         ids=lambda v: getattr(v, "id", v))
def test_one_missing_control_is_enough(case, switch):
    """Each control is necessary: turn off only that one and its attack works again."""
    if switch not in BUILT:
        pytest.skip("this control is not built yet")
    assert run_case(case, {switch}, _mode(case)) is True


def test_every_switch_has_an_attack():
    covered = {s for c in CASES for s in c.needs}
    assert covered == set(VULNS)
