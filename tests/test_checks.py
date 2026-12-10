from opteryx_access.checks import PLATFORM_IDENTITIES
from opteryx_access.checks import can_administer_pattern
from opteryx_access.checks import can_perform_action
from opteryx_access.checks import can_perform_workspace_action
from opteryx_access.checks import has_workspace_access
from opteryx_access.checks import implicit_grants
from opteryx_access.models import Grant
from opteryx_access.models import Policy


def test_local_table_is_read_only():
    assert can_perform_action([], "orders", "READ", identity="alice")
    assert not can_perform_action([], "orders", "DELETE", identity="alice")


def test_writer_grant_permits_delete_not_drop():
    grants = [Grant(role="writer", pattern="analytics.sales.*")]
    assert can_perform_action(grants, "analytics.sales.q1", "DELETE", identity="bob")
    assert not can_perform_action(grants, "analytics.sales.q1", "DROP", identity="bob")


def test_no_matching_grant_denies():
    grants = [Grant(role="writer", pattern="analytics.sales.*")]
    assert not can_perform_action(grants, "billing.invoices.q1", "READ", identity="alice")


def test_implicit_personal_namespace_owner():
    grants = implicit_grants("alice")
    assert Grant(role="owner", pattern="personal.alice.*") in grants
    assert can_perform_action([], "personal.alice.private", "DROP", identity="alice")
    assert not can_perform_action([], "personal.bob.private", "DROP", identity="alice")


def test_implicit_personal_namespace_covers_the_collection_itself():
    # `personal.alice.*` does not fnmatch `personal.alice` -- the trailing `.`
    # is a literal the bare collection name has nothing to match. The engine's
    # collection-level statements (CREATE COLLECTION, DROP COLLECTION, LOAD
    # SAMPLE) all check that two-part name, so without the exact-name pattern
    # an identity owns every dataset in their personal collection while being
    # refused the collection.
    grants = implicit_grants("alice")
    assert Grant(role="owner", pattern="personal.alice") in grants

    assert can_perform_action([], "personal.alice", "CREATE", identity="alice")
    assert can_perform_action([], "personal.alice", "DROP", identity="alice")
    assert can_perform_action([], "personal.alice", "READ", identity="alice")


def test_personal_collection_of_another_identity_is_refused():
    assert not can_perform_action([], "personal.bob", "CREATE", identity="alice")
    assert not can_perform_action([], "personal.bob", "READ", identity="alice")


def test_personal_collection_exact_name_does_not_match_a_prefix_neighbour():
    # The same trap the `.*` pattern has: `personal.alice2` must not be read as
    # covered by alice's exact-name grant.
    assert not can_perform_action([], "personal.alice2", "READ", identity="alice")


def test_anonymous_holds_no_personal_collection():
    assert not can_perform_action([], "personal.alice", "READ", identity=None)


def test_personal_collection_grant_does_not_reach_the_personal_workspace():
    # Stripped of a trailing `.*` the exact-name pattern reduces to itself, so
    # it cannot clear a whole-workspace check on `personal` -- which would hand
    # every identity authority over everyone else's namespace.
    grants = implicit_grants("alice")
    assert not can_perform_workspace_action(grants, "personal", "ALTER")
    assert not can_perform_workspace_action(grants, "personal", "DROP")


def test_personal_collection_pattern_is_glob_escaped():
    # As with the `.*` pattern, metacharacters in an identity must not widen
    # the collection the caller owns.
    assert not can_perform_action([], "personal.alice", "READ", identity="*")
    assert not can_perform_action([], "personal.alice", "READ", identity="?????")
    assert not can_perform_action([], "personal.alice", "READ", identity="[a-z]*")


def test_engine_private_personal_collection_is_still_refused():
    # The `$` deny runs before implicit grants, and the new exact-name pattern
    # is decided in that same pass.
    assert not can_perform_action([], "personal.$system", "READ", identity="$system")


def test_public_is_decided_by_issued_policies_alone():
    # `public` is an ordinary workspace: no implicit grant covers it, so the
    # issued policy decides, in both directions.
    assert not can_perform_action([], "public.security", "READ", identity="alice")
    owner = [Grant(role="owner", pattern="public.*")]
    assert can_perform_action(owner, "public.security", "DELETE", identity="alice")
    assert can_perform_action(owner, "public.security", "ALTER", identity="alice")
    reader = [Grant(role="reader", pattern="public.*")]
    assert can_perform_action(reader, "public.security", "READ", identity="alice")
    assert not can_perform_action(reader, "public.security", "WRITE", identity="alice")


def test_reserved_workspaces_never_fall_through_to_issued_grants():
    # The cap above used to hold only because every caller carried a `public.*`
    # reader grant that matched first. An anonymous session no longer does, so
    # the cap is a property of the reserved NAME: a resource there that no
    # implicit grant covers is refused, whatever an issued grant says -- a
    # policy that could not have been issued cannot be honoured either.
    assert not can_perform_action(
        [Grant(role="owner", pattern="samples.*")],
        "samples.tpch_sf1.lineitem",
        "READ",
        identity=None,
    )
    assert not can_perform_action(
        [Grant(role="owner", pattern="demo.*")], "demo.security.cisa_kev", "WRITE", identity="alice"
    )
    assert not can_perform_action(
        [Grant(role="owner", pattern="personal.bob.*")],
        "personal.bob.notes",
        "READ",
        identity="alice",
    )


def test_platform_identities_hold_nothing_implicit_on_public():
    # What they do in `public` is ISSUED policy (owner on `public.*`), provisioned
    # rather than granted through SQL. Without that policy they hold nothing there.
    for identity in PLATFORM_IDENTITIES:
        assert not any(g.pattern == "public.*" for g in implicit_grants(identity))
        assert not can_perform_action([], "public.security.cves", "READ", identity=identity)
        assert not can_perform_action([], "public.security.cves", "WRITE", identity=identity)


def test_platform_identities_act_on_public_through_an_issued_owner_policy():
    owner = [Grant(role="owner", pattern="public.*")]
    for identity in PLATFORM_IDENTITIES:
        for action in ("READ", "WRITE", "CREATE", "DROP", "ALTER"):
            assert can_perform_action(owner, "public.security.cves", action, identity=identity)


def test_platform_identity_match_is_case_insensitive():
    # Identities are casefolded everywhere else; a token minted with `XB500`
    # must still be recognised as the platform identity on the reserved workspaces.
    assert can_perform_action([], "samples.tpch_sf1.lineitem", "WRITE", identity="XB500")


def test_platform_identities_get_no_wider_than_the_reserved_workspaces():
    # The implicit exception is scoped to the workspaces it exists for.
    # Everywhere else a platform identity holds exactly what it was granted.
    assert not can_perform_action([], "analytics.sales.q1", "WRITE", identity="federator")
    assert not can_perform_action([], "public.security.cves", "WRITE", identity="federator")


def test_anonymous_has_no_personal_namespace():
    grants = implicit_grants(None)
    assert all(not g.pattern.startswith("personal.") for g in grants)
    assert [g.role for g in grants if g.pattern == "demo.*"] == ["reader"]
    assert not [g for g in grants if g.pattern in ("public.*", "samples.*")]


def test_can_perform_workspace_action_requires_whole_workspace_coverage():
    grants = [Grant(role="owner", pattern="analytics.*")]
    assert can_perform_workspace_action(grants, "analytics", "ALTER")

    narrower = [Grant(role="owner", pattern="analytics.sales.*")]
    assert not can_perform_workspace_action(narrower, "analytics", "ALTER")


def test_can_perform_workspace_action_filters_by_role_not_just_coverage():
    # Coverage of the whole workspace is necessary but not sufficient -- the
    # role held still has to be allowed to perform the action (ALTER is
    # owner-only; a reader covering the whole workspace must not clear it).
    grants = [Grant(role="reader", pattern="analytics.*")]
    assert not can_perform_workspace_action(grants, "analytics", "ALTER")


def test_can_perform_workspace_action_bare_pattern_matches_bare_workspace():
    grants = [Grant(role="owner", pattern="analytics")]
    assert can_perform_workspace_action(grants, "analytics", "ALTER")


def test_can_administer_pattern_empty_pattern_denied():
    policies = [Policy(principal="alice", role="owner", pattern="analytics.*")]
    assert not can_administer_pattern(policies, "alice", "")


def test_can_administer_pattern_no_policies_denied():
    assert not can_administer_pattern([], "alice", "analytics.*")


def test_has_workspace_access_owner_grants_access():
    policies = [Policy(principal="alice", role="owner", pattern="analytics.*")]
    assert has_workspace_access(policies, "alice")


def test_has_workspace_access_no_matching_policy_denied():
    policies = [Policy(principal="bob", role="owner", pattern="analytics.*")]
    assert not has_workspace_access(policies, "alice")
    assert not has_workspace_access([], "alice")


def test_has_workspace_access_writer_is_insufficient():
    policies = [Policy(principal="alice", role="writer", pattern="analytics.*")]
    assert not has_workspace_access(policies, "alice")


def test_can_administer_pattern_requires_coverage_not_just_workspace_presence():
    policies = [Policy(principal="alice", role="owner", pattern="billing.*")]
    assert can_administer_pattern(policies, "alice", "billing.invoices.*")
    assert not can_administer_pattern(policies, "alice", "ops.servers.*")


def test_can_administer_pattern_writer_is_insufficient():
    policies = [Policy(principal="alice", role="writer", pattern="analytics.*")]
    assert not can_administer_pattern(policies, "alice", "analytics.sales.*")


def test_a_policy_only_applies_to_the_principal_it_names():
    policies = [Policy(principal="alice", role="owner", pattern="analytics.*")]
    assert can_administer_pattern(policies, "alice", "analytics.sales.q1")
    assert not can_administer_pattern(policies, "bob", "analytics.sales.q1")
    # Including "*", which is no longer a principal that means anyone.
    assert not can_administer_pattern(
        [Policy(principal="*", role="owner", pattern="analytics.*")],
        "anyone",
        "analytics.sales.q1",
    )


# --- engine-private storage is denied, not merely ungranted ------------------


def test_engine_private_storage_is_denied_to_a_workspace_owner():
    """A covering grant is the whole point of this check.

    `validate_pattern` refuses to issue a policy naming `$system`, but nobody
    would need one: `analytics.*` matches `analytics.$system.relationships`
    already. Without the deny, every workspace owner reads the relationship
    store.
    """
    grants = [Grant(role="owner", pattern="analytics.*")]
    assert can_perform_action(grants, "analytics.sales.q1", "READ", identity="alice")
    for action in ("READ", "WRITE", "ALTER", "DROP", "CREATE", "GRANT"):
        assert not can_perform_action(
            grants, "analytics.$system.relationships", action, identity="alice"
        )


def test_engine_private_storage_is_denied_inside_a_personal_namespace():
    """Implicit grants are checked before issued ones, so the deny precedes both."""
    assert not can_perform_action(
        [], "personal.alice.$system.relationships", "READ", identity="alice"
    )


def test_engine_private_storage_is_denied_to_platform_identities():
    assert not can_perform_action([], "public.$system.relationships", "READ", identity="xb500")


def test_engine_private_storage_cannot_be_administered():
    policies = [Policy(principal="alice", role="owner", pattern="analytics.*")]
    assert not can_administer_pattern(policies, "alice", "analytics.$system.relationships")


def test_dollar_prefixed_local_relations_are_unaffected():
    """`$planets`, `$grants` and friends carry no dot and are session-local
    reads, decided before the deny is reached."""
    assert can_perform_action([], "$planets", "READ", identity="alice")
    assert not can_perform_action([], "$planets", "WRITE", identity="alice")
