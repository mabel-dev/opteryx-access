"""`anonymous` is a principal a policy can name, and it only ever reads.

Nothing is readable without signing in through an implicit grant (`demo`,
which was, is now a reserved name that reaches nothing; see
`test_demo_workspace`). Everything the open internet reads -- `public`, the
wrenchy-bench results in `opteryx.benchmarks` and the native code-coverage
trend in `opteryx.coverage`, read by public notebooks with no token -- is
published by issuing an ordinary `reader` policy to `ANONYMOUS_PRINCIPAL`.

Being an issued policy rather than an implicit grant, it does not cap: the
credential that uploads benchmark rows keeps WRITE through its own policy.
"""

import pytest
from fakes import FakePolicyStore

from opteryx_access import ANONYMOUS_PRINCIPAL
from opteryx_access import FIELDNOTES_COLLECTION
from opteryx_access import Grant
from opteryx_access import can_administer_pattern
from opteryx_access import can_perform_action
from opteryx_access import fieldnote_resource
from opteryx_access import has_workspace_access
from opteryx_access import implicit_grants
from opteryx_access import is_anonymous
from opteryx_access import validate_pattern
from opteryx_access import workspace_roles
from opteryx_access.exceptions import InvalidPatternError
from opteryx_access.exceptions import InvalidRoleError
from opteryx_access.grants import bootstrap_workspace
from opteryx_access.grants import grant
from opteryx_access.grants import update_grant
from opteryx_access.models import Policy

# What the `opteryx` owners would issue to `anonymous`, as a service hands it to
# the check: the collection itself and everything in it.
PUBLISHED = [
    Grant(role="reader", pattern="opteryx.benchmarks"),
    Grant(role="reader", pattern="opteryx.benchmarks.*"),
    Grant(role="reader", pattern="opteryx.coverage"),
    Grant(role="reader", pattern="opteryx.coverage.*"),
]

PUBLISHED_RESOURCES = [
    "opteryx.benchmarks",
    "opteryx.benchmarks.telemetry",
    "opteryx.benchmarks.runs",
    "opteryx.coverage",
    "opteryx.coverage.native",
]

ANONYMOUS_CALLERS = [None, "", "anonymous", "ANONYMOUS", " anonymous "]


def _can(resource, action, identity, grants=PUBLISHED):
    return can_perform_action(list(grants), resource, action, identity=identity)


# --------------------------------------------------------------------------
# 1. Anonymous reads what was published to it, and nothing else
# --------------------------------------------------------------------------


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
@pytest.mark.parametrize("resource", PUBLISHED_RESOURCES)
def test_anonymous_reads_the_published_collections(identity, resource):
    assert _can(resource, "READ", identity)


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
@pytest.mark.parametrize(
    "resource",
    [
        "opteryx.ops.findings",
        "opteryx.ops",
        "opteryx.benchmarks_private.x",
        "opteryx.information_schema.tables",
        "opteryx.benchmarks.$private",
        "public.astronomy.planets",
        "analytics.sales.q1",
    ],
)
def test_anonymous_reads_nothing_else_in_opteryx_or_beyond(identity, resource):
    assert not _can(resource, "READ", identity)


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
def test_without_the_published_policies_anonymous_reads_nothing(identity):
    assert not _can("opteryx.benchmarks.telemetry", "READ", identity, grants=())
    assert not _can("public.security.cisa_kev", "READ", identity, grants=())
    assert not _can("demo.security.cisa_kev", "READ", identity, grants=())


# --------------------------------------------------------------------------
# 2. Read only, whatever it is handed
# --------------------------------------------------------------------------


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
@pytest.mark.parametrize("resource", PUBLISHED_RESOURCES)
@pytest.mark.parametrize(
    "action", ["WRITE", "CREATE", "DELETE", "DROP", "ALTER", "REFRESH", "AUTOMATE", "GRANT"]
)
def test_anonymous_cannot_change_the_published_collections(identity, resource, action):
    assert not _can(resource, action, identity)


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
def test_a_stored_owner_policy_for_anonymous_still_only_reads(identity):
    # Written straight into the store, or a service handing an anonymous
    # request the wrong grants: the check refuses every action but READ.
    owner = [Grant(role="owner", pattern="opteryx.benchmarks.*")]
    assert _can("opteryx.benchmarks.telemetry", "READ", identity, owner)
    for action in ("WRITE", "DROP", "AUTOMATE"):
        assert not _can("opteryx.benchmarks.telemetry", action, identity, owner)


def test_anonymous_never_administers_anything():
    stored = [Policy(principal="anonymous", role="owner", pattern="opteryx.benchmarks.*")]
    assert not can_administer_pattern(stored, "anonymous", "opteryx.benchmarks.*")
    assert not has_workspace_access(stored, "anonymous")


def test_the_name_anonymous_holds_no_personal_namespace():
    assert implicit_grants("anonymous") == implicit_grants(None)
    assert not _can("personal.anonymous.notes", "READ", "anonymous", grants=())
    assert is_anonymous(None) and is_anonymous("Anonymous")
    assert not is_anonymous("alice")


def test_publishing_a_collection_does_not_open_the_workspace_information_schema():
    assert workspace_roles("opteryx", None, PUBLISHED) == []
    assert workspace_roles("opteryx", "anonymous", PUBLISHED) == []
    assert workspace_roles("demo", None, PUBLISHED) == []


# --------------------------------------------------------------------------
# 3. Signed-in behaviour is unchanged
# --------------------------------------------------------------------------


def test_the_upload_credential_keeps_write():
    # Not an implicit grant, so nothing caps the writer's own policy.
    uploader = [Grant(role="writer", pattern="opteryx.benchmarks.*")] + PUBLISHED
    assert _can("opteryx.benchmarks.runs", "WRITE", "wrenchy-bench", uploader)
    assert not _can("opteryx.benchmarks.runs", "DROP", "wrenchy-bench", uploader)


def test_the_workspace_owner_keeps_drop():
    owner = [Grant(role="owner", pattern="opteryx.*")] + PUBLISHED
    assert _can("opteryx.coverage.native", "DROP", "justin", owner)
    assert _can("opteryx.ops.findings", "WRITE", "justin", owner)


def test_a_signed_in_caller_holding_the_published_reads_reads_only():
    assert _can("opteryx.benchmarks.telemetry", "READ", "alice")
    assert not _can("opteryx.benchmarks.telemetry", "WRITE", "alice")
    assert not _can("opteryx.ops.findings", "READ", "alice")


# --------------------------------------------------------------------------
# 4. Issuing: reader, and only reader
# --------------------------------------------------------------------------


def _opteryx_store():
    store = FakePolicyStore()
    store.seed("opteryx", Policy(principal="justin", role="owner", pattern="opteryx.*"))
    return store


@pytest.mark.parametrize("principal", ["anonymous", "Anonymous"])
def test_an_owner_can_publish_a_collection_to_anonymous(principal):
    store = _opteryx_store()
    policy_id = grant(
        store,
        actor="justin",
        workspace="opteryx",
        principal=principal,
        role="reader",
        pattern="opteryx.benchmarks.*",
    )
    stored = store.get_policy("opteryx", policy_id)
    assert (stored.principal, stored.role) == (ANONYMOUS_PRINCIPAL, "reader")


@pytest.mark.parametrize("role", ["writer", "owner"])
def test_anonymous_cannot_be_granted_more_than_reader(role):
    with pytest.raises(InvalidRoleError, match="anonymous"):
        grant(
            _opteryx_store(),
            actor="justin",
            workspace="opteryx",
            principal="anonymous",
            role=role,
            pattern="opteryx.benchmarks.*",
        )


def test_an_anonymous_reader_policy_cannot_be_raised():
    store = _opteryx_store()
    policy_id = grant(
        store,
        actor="justin",
        workspace="opteryx",
        principal="anonymous",
        role="reader",
        pattern="opteryx.coverage.*",
    )
    with pytest.raises(InvalidRoleError, match="anonymous"):
        update_grant(
            store,
            actor="justin",
            workspace="opteryx",
            policy_id=policy_id,
            role="writer",
            pattern="opteryx.coverage.*",
        )
    assert store.get_policy("opteryx", policy_id).role == "reader"


def test_bootstrap_cannot_make_anonymous_more_than_reader():
    with pytest.raises(InvalidRoleError, match="anonymous"):
        bootstrap_workspace(
            FakePolicyStore(),
            actor="justin",
            workspace="fresh",
            grants=[("justin", "owner"), ("anonymous", "writer")],
        )


def test_anonymous_cannot_be_issued_a_reserved_workspace():
    with pytest.raises(InvalidPatternError):
        grant(
            _opteryx_store(),
            actor="justin",
            workspace="samples",
            principal="anonymous",
            role="reader",
            pattern="samples.*",
        )


def test_anonymous_can_be_issued_public():
    # `public` is an ordinary workspace: what the open internet reads there is
    # an issued `anonymous` policy, not an implicit grant.
    store = FakePolicyStore()
    store.seed("public", Policy(principal="justin", role="owner", pattern="public.*"))
    grant(
        store,
        actor="justin",
        workspace="public",
        principal="anonymous",
        role="reader",
        pattern="public.*",
    )
    issued = [Grant(role="reader", pattern="public.*")]
    assert can_perform_action(issued, "public.security.cisa_kev", "READ", identity=None)
    assert can_perform_action(issued, "public.security._cve_risk_signals", "READ", identity=None)
    assert not can_perform_action(issued, "public.security.cisa_kev", "WRITE", identity=None)


# ── Fieldnotes ──────────────────────────────────────────────────────────────
# A fieldnote is named in grants as `{workspace}.fieldnotes.{name}`, so an
# owner publishes one exactly as they publish a dataset.

PUBLISHED_FIELDNOTE = [Grant(role="reader", pattern="opteryx.fieldnotes.benchmarks")]


def test_a_fieldnote_is_named_in_its_workspaces_fieldnotes_collection():
    assert FIELDNOTES_COLLECTION == "fieldnotes"
    assert fieldnote_resource("opteryx", "benchmarks") == "opteryx.fieldnotes.benchmarks"


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
def test_anonymous_reads_a_published_fieldnote(identity):
    resource = fieldnote_resource("opteryx", "benchmarks")
    assert can_perform_action(PUBLISHED_FIELDNOTE, resource, "READ", identity=identity)


@pytest.mark.parametrize("identity", ANONYMOUS_CALLERS)
@pytest.mark.parametrize(
    "resource",
    [
        fieldnote_resource("opteryx", "internal"),
        fieldnote_resource("other", "benchmarks"),
        "opteryx.benchmarks.runs",
    ],
)
def test_publishing_one_fieldnote_publishes_nothing_else(identity, resource):
    assert not can_perform_action(PUBLISHED_FIELDNOTE, resource, "READ", identity=identity)


@pytest.mark.parametrize("action", ["WRITE", "DELETE", "DROP", "ALTER"])
def test_anonymous_cannot_change_a_published_fieldnote(action):
    resource = fieldnote_resource("opteryx", "benchmarks")
    assert not can_perform_action(PUBLISHED_FIELDNOTE, resource, action, identity=None)


def test_publishing_a_dataset_collection_does_not_publish_fieldnotes():
    resource = fieldnote_resource("opteryx", "benchmarks")
    assert not can_perform_action(PUBLISHED, resource, "READ", identity=None)


def test_a_hyphenated_fieldnote_is_published_only_through_the_whole_collection():
    with pytest.raises(InvalidPatternError):
        validate_pattern("opteryx.fieldnotes.wrenchy-bench")
    every_fieldnote = [Grant(role="reader", pattern=validate_pattern("opteryx.fieldnotes.*"))]
    resource = fieldnote_resource("opteryx", "wrenchy-bench")
    assert can_perform_action(every_fieldnote, resource, "READ", identity=None)
