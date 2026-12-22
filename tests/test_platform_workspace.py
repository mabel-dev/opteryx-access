"""`platform.*`: readable by any signed-in identity, rows filtered to its account.

The grant is a FLOOR (it never caps an issued policy) and the filter is
declared once, in `opteryx_access.visibility`, for every service to ask.
"""

from fnmatch import fnmatchcase

from opteryx_access import DENY_ALL_ACCOUNT
from opteryx_access import EVERY_ACCOUNT
from opteryx_access import PLATFORM_READ_POLICY
from opteryx_access import ROW_FILTERED_NAMESPACE
from opteryx_access import Grant
from opteryx_access import can_perform_action
from opteryx_access import implicit_access
from opteryx_access import is_row_filter_exempt
from opteryx_access import visibility_filters
from opteryx_access import workspace_roles

RELATIONS = (
    "platform.billing.charges_daily",
    "platform.billing.charges_daily_metered",
    "platform.billing.charges_daily_storage",
    "platform.billing.usage_daily_by_workspace",
    "platform.billing.events",
    "platform.billing.account_daily",
    "platform.pricing.rate_card",
    "platform.something_new.not_created_yet",
)


# --- the grant ---------------------------------------------------------------


def test_any_signed_in_identity_reads_every_platform_relation():
    # Every relation a view expands to, not just the views: Opteryx views run
    # with the caller's rights, so a grant on the view alone grants nothing.
    for relation in RELATIONS:
        assert can_perform_action([], relation, "READ", identity="ginny"), relation


def test_anonymous_reads_nothing_in_platform():
    for relation in RELATIONS:
        assert not can_perform_action([], relation, "READ", identity=None), relation
        assert not can_perform_action([], relation, "READ", identity="anonymous"), relation


def test_the_floor_confers_read_only():
    for action in ("WRITE", "UPDATE", "DELETE", "CREATE", "REFRESH", "DROP", "ALTER", "AUTOMATE"):
        assert not can_perform_action(
            [], "platform.billing.charges_daily", action, identity="ginny"
        ), action


def test_the_floor_does_not_cap_an_issued_policy():
    # Unlike `samples.*`: the identities that maintain `platform` hold issued
    # policies there, and an implicit reader grant must not demote them.
    owner = [Grant(role="owner", pattern="platform.*")]
    writer = [Grant(role="writer", pattern="platform.billing.*")]
    assert can_perform_action(owner, "platform.billing.events", "DROP", identity="joocer")
    assert can_perform_action(writer, "platform.billing.events", "WRITE", identity="xb500")
    assert can_perform_action(
        [Grant(role="owner", pattern="platform.*")],
        "platform.billing.charges_daily_metered",
        "REFRESH",
        identity="opteryx_runner",
    )


def test_the_floor_is_reported_with_its_own_label():
    held, label = implicit_access("platform.billing.charges_daily", "ginny")
    assert (held.role, held.pattern, label) == ("reader", "platform.*", PLATFORM_READ_POLICY)
    assert implicit_access("platform.billing.charges_daily", None) is None


def test_a_service_can_prefer_the_issued_policy_when_reporting():
    assert implicit_access("platform.billing.charges_daily", "ginny", include_floor=False) is None
    # Capping implicit grants are still reported with the floor excluded.
    assert implicit_access("samples.x.y", "ginny", include_floor=False) is not None


def test_workspace_roles_lists_the_floor_after_issued_grants():
    issued = [Grant(role="writer", pattern="platform.billing.*")]
    assert workspace_roles("platform", "ginny", issued) == ["writer", "reader"]
    assert workspace_roles("platform", "ginny") == ["reader"]
    assert workspace_roles("platform", None) == []


# --- the row filter ----------------------------------------------------------


def _own(account, identity):
    """The filter a non-exempt `identity` billed to `account` gets."""
    return {
        "platform.*": [
            [("billing_account", "Eq", account)],
            [("billing_account", "Eq", EVERY_ACCOUNT)],
        ],
        "platform.activity.*": [[("submitted_by", "Eq", identity)]],
    }


def test_one_namespace_covers_every_platform_relation():
    assert ROW_FILTERED_NAMESPACE == "platform.*"
    for relation in RELATIONS:
        assert fnmatchcase(relation, ROW_FILTERED_NAMESPACE), relation
    for relation in ("public.x.y", "opteryx.ops.auth_events", "platformx.a.b"):
        assert not fnmatchcase(relation, ROW_FILTERED_NAMESPACE), relation


def test_a_caller_sees_their_own_account():
    filters = visibility_filters(identity="ginny", billing_account="QI0xJ2yX93PwMCVT10AD")
    assert filters == _own("QI0xJ2yX93PwMCVT10AD", "ginny")


def test_an_unknown_account_is_denied_never_unfiltered():
    for account in (None, "", "   "):
        for identity in ("ginny", None):
            filters = visibility_filters(identity=identity, billing_account=account)
            assert filters == _own(DENY_ALL_ACCOUNT, identity or DENY_ALL_ACCOUNT)


def test_data_admin_is_exempt_in_either_spelling():
    for names in (
        ["data_admin"],
        ["user_admin", "data_admin"],
        ["urn:opteryx:entitlement:data_admin"],
    ):
        assert (
            visibility_filters(identity="ginny", billing_account="acme", entitlements=names) == {}
        )
    assert (
        visibility_filters(identity="ginny", billing_account="acme", entitlements=["user_admin"])
        != {}
    )


def test_platform_jobs_that_compute_over_every_account_are_exempt():
    # opteryx_runner rebuilds the billing materialized views; filtered, it
    # truncated them to the house account (2026-11-17). xb500 runs spend_check
    # and the invoice run. Both bill to `opteryx`.
    for identity in ("opteryx_runner", "xb500", "XB500"):
        assert visibility_filters(identity=identity, billing_account="opteryx") == {}
        assert is_row_filter_exempt(identity=identity, billing_account=None)


def test_the_house_account_itself_is_not_exempt():
    # Exempting the account would exempt every house user.
    filters = visibility_filters(identity="joocer", billing_account="opteryx")
    assert filters == _own("opteryx", "joocer")


def test_the_legacy_federator_account_stays_exempt():
    assert visibility_filters(identity="someone", billing_account="federator") == {}


def test_identity_and_account_are_required():
    import pytest

    with pytest.raises(TypeError):
        visibility_filters(billing_account="acme")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        visibility_filters(identity="ginny")  # type: ignore[call-arg]


def test_rows_belonging_to_every_account_are_visible_to_every_caller():
    # The standard rate cards: reference data with no single owner.
    for account in ("acme", None):
        clauses = visibility_filters(identity="ginny", billing_account=account)["platform.*"]
        assert [("billing_account", "Eq", EVERY_ACCOUNT)] in clauses


def test_every_account_is_a_literal_no_account_can_hold():
    assert EVERY_ACCOUNT == "*"
    assert EVERY_ACCOUNT != DENY_ALL_ACCOUNT


def test_query_history_is_the_callers_own_rows_whatever_their_role():
    for entitlements in ([], ["user_admin"], ["platform_admin"]):
        filters = visibility_filters(
            identity="ginny", billing_account="acme", entitlements=entitlements
        )
        assert filters["platform.activity.*"] == [[("submitted_by", "Eq", "ginny")]]
        assert filters["platform.*"][0] == [("billing_account", "Eq", "acme")]


def test_query_history_without_an_identity_is_denied():
    for identity in (None, "", "  "):
        filters = visibility_filters(identity=identity, billing_account="acme")
        assert filters["platform.activity.*"] == [[("submitted_by", "Eq", DENY_ALL_ACCOUNT)]]
