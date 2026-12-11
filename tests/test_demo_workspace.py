"""`demo` is a reserved name that reaches nothing.

It was the one workspace readable without signing in until December 2026,
when `public` became an ordinary workspace readable through the policies
issued to `anonymous`. The workspace was dropped; the name stays reserved so
no one can claim it (old `/demo/...` links still circulate). Reserved with no
implicit grant, nothing under it is reachable by anyone, and no policy can be
written over it.

Also pinned here: the policy labels a service reports for an implicit read,
and the helpers that let a service list and decide from this package instead
of keeping its own copy of these rules.
"""

import pytest

from opteryx_access import AUTHENTICATED_READ_POLICY
from opteryx_access import PERSONAL_POLICY
from opteryx_access import PLATFORM_MAINTENANCE_POLICY
from opteryx_access import Grant
from opteryx_access import can_perform_action
from opteryx_access import implicit_access
from opteryx_access import implicit_grants
from opteryx_access import implicitly_readable_workspaces
from opteryx_access import workspace_roles
from opteryx_access.exceptions import InvalidPatternError
from opteryx_access.patterns import RESERVED_WORKSPACES
from opteryx_access.patterns import validate_pattern

DEMO = "demo.security.cisa_kev"


def _can(resource, action, identity, grants=()):
    return can_perform_action(list(grants), resource, action, identity=identity)


# --------------------------------------------------------------------------
# 1. Nobody reaches demo
# --------------------------------------------------------------------------


@pytest.mark.parametrize("identity", [None, "anonymous", "alice", "xb500", "federator"])
@pytest.mark.parametrize(
    "action", ["READ", "WRITE", "CREATE", "DELETE", "DROP", "AUTOMATE", "REFRESH"]
)
def test_nobody_can_do_anything_in_demo(identity, action):
    assert not _can(DEMO, action, identity)
    assert not _can("demo.security", action, identity)


@pytest.mark.parametrize("identity", [None, "alice", "xb500"])
def test_an_issued_policy_cannot_reach_demo(identity):
    # A policy written straight into the store, bypassing `validate_pattern`,
    # still confers nothing: a reserved workspace is decided by implicit grants
    # alone, and demo has none.
    issued = [Grant(role="owner", pattern="demo.*"), Grant(role="owner", pattern="*")]
    assert not _can(DEMO, "READ", identity, issued)
    assert not _can(DEMO, "WRITE", identity, issued)


def test_demo_holds_no_implicit_grant():
    for identity in (None, "alice", "xb500", "federator"):
        assert not [g for g in implicit_grants(identity) if g.pattern.startswith("demo")]


@pytest.mark.parametrize(
    "resource",
    ["public.astronomy.planets", "public.astronomy", "samples.tpch_sf1.lineitem"],
)
def test_an_anonymous_session_reads_neither_public_nor_samples_implicitly(resource):
    # `public` is read through the policies issued to `anonymous`, never implicitly.
    assert not _can(resource, "READ", None)


# --------------------------------------------------------------------------
# 2. The name stays reserved
# --------------------------------------------------------------------------


def test_no_policy_may_be_written_over_demo():
    assert "demo" in RESERVED_WORKSPACES
    with pytest.raises(InvalidPatternError, match="demo"):
        validate_pattern("demo.*")
    with pytest.raises(InvalidPatternError):
        validate_pattern("demo.security.*")


@pytest.mark.parametrize("pattern", ["dem*.*", "*.security.*", "d?mo.*"])
def test_a_wildcard_cannot_reach_a_reserved_workspace(pattern):
    # control.opteryx kept its own fnmatch check for this; the shape rule here
    # (a literal workspace segment) already refuses every such pattern, which
    # is what lets control call `validate_pattern` instead.
    with pytest.raises(InvalidPatternError):
        validate_pattern(pattern)


# --------------------------------------------------------------------------
# 3. Reporting and listing helpers
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("resource", "identity", "role", "label"),
    [
        ("samples.tpch_sf1.lineitem", "alice", "reader", AUTHENTICATED_READ_POLICY),
        ("personal.alice.notes", "alice", "owner", PERSONAL_POLICY),
        ("samples.tpch_sf1.lineitem", "xb500", "writer", PLATFORM_MAINTENANCE_POLICY),
        ("samples.tpch_sf1.lineitem", "federator", "writer", PLATFORM_MAINTENANCE_POLICY),
    ],
)
def test_implicit_access_reports_the_rule_that_applied(resource, identity, role, label):
    held, reported = implicit_access(resource, identity)
    assert (held.role, reported) == (role, label)


@pytest.mark.parametrize(
    ("resource", "identity"),
    [
        ("analytics.sales.q1", "alice"),
        ("public.astronomy.planets", None),
        ("public.astronomy.planets", "alice"),
        ("public.astronomy.planets", "xb500"),
        ("public.security.cisa_kev", None),
        ("personal.bob.notes", "alice"),
        (DEMO, None),
        (DEMO, "alice"),
        (DEMO, "xb500"),
        ("demo.$private.thing", "alice"),
        ("local_table", "alice"),
    ],
)
def test_implicit_access_is_none_where_no_implicit_grant_decides(resource, identity):
    assert implicit_access(resource, identity) is None


def test_implicit_access_agrees_with_enforcement():
    # The label must name the grant that is actually enforced, so the two can
    # never be read off different lists.
    for identity in (None, "alice", "xb500"):
        for resource in (DEMO, "public.astronomy.planets", "samples.tpch_sf1.x"):
            found = implicit_access(resource, identity)
            assert (found is not None and found[0].role is not None) == _can(
                resource, "READ", identity
            ), (resource, identity)


def test_implicitly_readable_workspaces():
    # A starting point for listing, not a decision. An anonymous caller reads
    # nothing implicitly: everything it reads is an issued `anonymous` policy.
    assert implicitly_readable_workspaces(None) == set()
    assert implicitly_readable_workspaces("alice") == {"personal", "samples", "platform"}


def test_workspace_roles_puts_implicit_first_then_issued():
    issued = [
        Grant(role="writer", pattern="analytics.*"),
        Grant(role="owner", pattern="analytics.x.y"),
    ]
    assert workspace_roles("analytics", "alice", issued) == ["writer", "owner"]
    assert workspace_roles("public", "alice", issued) == []
    assert workspace_roles("public", "xb500") == []
    assert workspace_roles("samples", "xb500") == ["writer", "reader"]
    assert workspace_roles("demo", None) == []
    assert workspace_roles("demo", "xb500") == []
    assert workspace_roles("samples", None) == []
    assert workspace_roles("personal", "alice") == ["owner", "owner"]
    assert workspace_roles("ANALYTICS", "alice", issued) == ["writer", "owner"]
