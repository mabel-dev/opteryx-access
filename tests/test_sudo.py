"""Super actions: a role AND sudo mode, judged in that order."""

import time
from types import SimpleNamespace

import pytest
from fakes import FakePolicyStore

from opteryx_access import actions
from opteryx_access.actions import sudo_active
from opteryx_access.capability import capability
from opteryx_access.checks import can_perform_action
from opteryx_access.checks import can_perform_workspace_action
from opteryx_access.checks import require_sudo
from opteryx_access.exceptions import InvalidActionError
from opteryx_access.exceptions import SudoRequiredError
from opteryx_access.models import Grant
from opteryx_access.models import Policy

OWNER = [Grant(role="owner", pattern="ws.*")]
READER = [Grant(role="reader", pattern="ws.*")]


@pytest.fixture
def drop_is_super(monkeypatch):
    monkeypatch.setattr(actions, "SUPER_ACTIONS", frozenset({"DROP"}))


def _table(grants, **kw):
    return can_perform_action(grants, "ws.c.t", "DROP", identity="bob", **kw)


def _workspace(grants, **kw):
    return can_perform_workspace_action(grants, "ws", "DROP", **kw)


both = pytest.mark.parametrize("check", [_table, _workspace])


def test_the_super_actions():
    assert actions.SUPER_ACTIONS == {
        "CREATE_WORKSPACE",
        "CREATE_BILLING_ACCOUNT",
        "DELETE_BILLING_ACCOUNT",
        "CHANGE_CARD",
    }


def test_no_role_confers_a_service_action():
    assert not actions.SERVICE_ACTIONS & set(actions.ACTION_ROLES)


@pytest.mark.parametrize("action", sorted(actions.SUPER_ACTIONS))
def test_a_service_can_require_sudo(action):
    with pytest.raises(SudoRequiredError) as caught:
        require_sudo(action, None)
    assert caught.value.action == action
    with pytest.raises(SudoRequiredError):
        require_sudo(action, time.time() - 1)
    require_sudo(action, time.time() + 60)


def test_requiring_sudo_for_an_unknown_action_is_an_error():
    with pytest.raises(InvalidActionError):
        require_sudo("CHANGE_CRAD", time.time() + 60)


def test_dropping_through_sql_never_asks_for_sudo():
    assert can_perform_workspace_action(OWNER, "ws", "DROP") is True


@both
def test_an_ordinary_action_never_asks_for_sudo(check):
    assert check(OWNER) is True


@both
def test_a_super_action_asks_a_caller_whose_role_allows_it(check, drop_is_super):
    with pytest.raises(SudoRequiredError) as caught:
        check(OWNER)
    assert caught.value.action == "DROP"


@both
def test_a_super_action_goes_ahead_in_sudo_mode(check, drop_is_super):
    assert check(OWNER, sudo_until=time.time() + 60) is True


@both
def test_expired_sudo_mode_asks_again(check, drop_is_super):
    with pytest.raises(SudoRequiredError):
        check(OWNER, sudo_until=time.time() - 1)


@both
@pytest.mark.parametrize("sudo_until", [None, time.time() + 60])
def test_sudo_mode_never_stands_in_for_a_role(check, drop_is_super, sudo_until):
    """Refused, not prompted: they could not use the code."""
    assert check(READER, sudo_until=sudo_until) is False


@pytest.mark.parametrize("value", [None, True, "9999999999", "", [], {}])
def test_an_unreadable_claim_is_not_a_confirmation(value):
    assert sudo_active(value) is False


def test_the_capability_reads_sudo_until_off_the_session(drop_is_super):
    session = SimpleNamespace(user="bob", access_policies=[{"role": "owner", "pattern": "ws.*"}])
    with pytest.raises(SudoRequiredError):
        capability().can_perform_action(session, "ws.c.t", "DROP")
    with pytest.raises(SudoRequiredError):
        capability().can_perform_workspace_action(session, "ws", "DROP")

    session.sudo_until = time.time() + 60
    assert capability().can_perform_action(session, "ws.c.t", "DROP")
    assert capability().can_perform_workspace_action(session, "ws", "DROP")


def test_another_principal_is_judged_by_role_alone(drop_is_super):
    store = FakePolicyStore()
    store.seed("ws", Policy(principal="bob", role="owner", pattern="ws.*"))
    assert capability(store).can_principal_perform_action("bob", "ws.c.t", "DROP") is True
