"""Whether a caller may do something, given the grants they hold.

Two families of check, ported from two previously-separate implementations:

- `can_perform_action` / `can_perform_workspace_action` -- data-plane checks
  against a resource, ported from opteryx-core's
  `opteryx.managers.permissions.can_perform_action` /
  `can_perform_workspace_action`. Takes a plain list of `Grant` (role +
  pattern only), matching what a JWT's `policies` claim / an
  `ExecutionContext.access_policies` carries.
- `can_administer_pattern` / `has_workspace_access` -- administrative-plane
  checks against stored `Policy` documents, ported from policy.opteryx/
  control.opteryx's `app/routes/v1/access.py` (`_check_pattern_access`,
  `_check_workspace_access`).

The two families take different inputs because they answer different
questions: a `Grant` is role plus pattern, all that deciding a data action
needs; a `Policy` also carries the principal it was issued to, which is what
an administrative check has to reason about.

Administering grants is not a separate notion of authority with its own role
list -- it is the `GRANT` action in `opteryx_access.actions.ACTION_ROLES`,
checked the same way as any other action, so what it requires is stated once
in that table alongside `DROP` and the rest.

The data-plane checks also take `entitlements` (see
`opteryx_access.entitlements`) -- authority over a namespace's OPERATIONS,
carried as actions on a pattern rather than as a role, and resolved from the
names the identity system issues. They are consulted before everything else,
for the reason spelled out in `can_perform_action`.
"""

import os
from collections.abc import Iterable

from opteryx_access.actions import ACTION_ROLES
from opteryx_access.actions import SERVICE_ACTIONS
from opteryx_access.actions import action_allowed_for_role
from opteryx_access.actions import is_super
from opteryx_access.actions import sudo_active
from opteryx_access.entitlements import entitlement_permits
from opteryx_access.entitlements import entitlement_permits_workspace_action
from opteryx_access.exceptions import InvalidActionError
from opteryx_access.exceptions import SudoRequiredError
from opteryx_access.models import Entitlement
from opteryx_access.models import Grant
from opteryx_access.models import Policy
from opteryx_access.patterns import RESERVED_WORKSPACES
from opteryx_access.patterns import escape_glob
from opteryx_access.patterns import is_engine_private
from opteryx_access.patterns import normalize
from opteryx_access.patterns import resource_matches

# The platform's own automation identities. `public` is an ordinary workspace,
# so what they hold there is ISSUED policy (owner on `public.*`), not anything
# declared here; `GRANT`/`REVOKE` refuse them (`_refuse_platform_identity`), so
# those rows are provisioned, never granted through SQL. What IS declared here
# is their implicit access to the reserved workspace `samples`, where
# no policy can be issued.
#
# This is deliberately a short, closed list of platform identities, not a role
# or a flag on an account: an exception that anything could opt into would not
# be one.
# Everything held here is reported by `SHOW GRANTS` for these identities (see
# `opteryx_access.capability`), so it is at least visible where a policy row
# would have been.
#
# What this rests on: whoever issues tokens must never mint one whose `sub` is
# a name in this set for anyone but the platform. Nothing here can check that
# -- an identity arrives already authenticated -- so these names have to be
# unregisterable wherever accounts are created.
PLATFORM_IDENTITIES: frozenset[str] = frozenset({"federator", "xb500"})


# The one platform identity the compactor submits as, and so the one a
# workspace's `maintenance` setting grants WRITE to.
#
# ONE NAME FOR ONE THING, and the name is `COMPACTION_IDENTITY` because two
# other services already read that variable for the same identity: xb500's
# `trigger_compaction`, which submits the `OPTIMIZE`, and jobs.opteryx's
# `maintenance_billing.platform_identity`, which decides both what is
# house-billed and who may claim trigger provenance. Three readers, one
# variable: pointing the platform at a new identity moves all of them or none.
# Splitting them is the documented failure mode - a gate matching an identity
# nothing submits as, which fails quietly.
#
# Defaulted rather than required, because an unset value here must not stop a
# workspace answering "is maintenance on"; the default is the identity in use.
MAINTENANCE_IDENTITY_ENV = "COMPACTION_IDENTITY"
MAINTENANCE_IDENTITY_DEFAULT = "federator"


def maintenance_identity() -> str:
    """The identity a workspace's `maintenance` setting grants WRITE to.

    Read per call rather than bound at import: the retirement of `federator`
    moves this, and a module-level constant would be frozen for the life of
    the process and need a redeploy to notice.
    """
    return normalize(
        os.environ.get(MAINTENANCE_IDENTITY_ENV, "").strip() or MAINTENANCE_IDENTITY_DEFAULT
    )


# The principal a policy names to make data readable by anyone with an internet
# connection -- `opteryx.benchmarks.*`, say, read by public notebooks with no
# token. An ordinary issued policy, so it is granted, listed and revoked by the
# workspace's owners like any other, and it does NOT cap: whoever holds WRITE
# there through their own policy keeps it.
#
# READ ONLY, without exception, enforced twice: `grants.grant` and friends
# refuse to issue it anything but `reader`, and `can_perform_action` refuses
# an anonymous caller every action but READ whatever grants it is handed -- so
# a policy written straight into the store, or a service that hands an
# anonymous request the wrong grants, still confers nothing but reads.
#
# "anonymous" names NOBODY. A caller whose identity is this name is treated as
# having no identity (no personal namespace, READ only), and whoever issues
# tokens must never mint one with this `sub` -- otherwise that holder would be
# the one person in the world reading as everyone.
ANONYMOUS_PRINCIPAL = "anonymous"


def is_anonymous(identity: str | None) -> bool:
    """Whether `identity` is an anonymous caller: none at all, or `ANONYMOUS_PRINCIPAL`."""
    return not identity or normalize(identity) == ANONYMOUS_PRINCIPAL


# The name each implicit grant is reported under wherever a service has to say
# WHY a caller may read something (odata's `policy` field, for one). Declared
# here, beside the grants they label, so a service never has to work out for
# itself which hardcoded rule applied -- that working-out is an access decision.
PERSONAL_POLICY = "always-allow-personal"
# The label a service gives a read that reaches a caller through a policy issued
# to `ANONYMOUS_PRINCIPAL` (no implicit grant carries it).
GLOBAL_UNAUTHENTICATED_READ_POLICY = "always-allow-read-global-unauthenticated"
AUTHENTICATED_READ_POLICY = "always-allow-read-any-authenticated-user"
PLATFORM_READ_POLICY = "always-allow-read-platform-own-billing-account"
PLATFORM_MAINTENANCE_POLICY = "always-allow-platform-maintenance"
VIRTUAL_INFORMATION_SCHEMA_POLICY = "virtual-information-schema"


# The platform's own workspace: billing, usage and audit relations about every
# account, each row naming the account it belongs to in `billing_account`.
#
# READABLE BY ANY SIGNED-IN IDENTITY, and every row filtered to the caller's
# billing account (`opteryx_access.visibility`). The grant and the filter are
# one decision, stated in this package so no service carries a list of its own:
# a per-service list of readable relations drifted between services, and
# because views run with the caller's rights, a grant on a view without the
# relations it expands to was a grant on nothing.
#
# A FLOOR, NOT A CAP -- unlike every other implicit grant. The reserved
# workspaces are capped by their implicit grants; `platform` holds issued
# policies (its owners, the identities that maintain it) that must keep
# working, so this grant is consulted AFTER them and can only add READ.
#
# What this opens, deliberately: within a shared billing account every member
# reads the account's rows, including `platform.billing.events` -- who ran
# what, and the SQL. That is the audit trail an account's members get.
PLATFORM_WORKSPACE = "platform"


def _implicit(identity: str | None) -> list[tuple[Grant, str]]:
    """Every implicit grant `identity` holds, in evaluation order, with its label.

    The single declaration behind `implicit_grants` and `implicit_access`; see
    `implicit_grants` for what each grant is and why. The FLOOR grants
    (`_floor`) are not here: they are evaluated after issued grants, not
    before them.
    """
    held: list[tuple[Grant, str]] = []
    if is_anonymous(identity):
        identity = None
    if identity:
        normalized = normalize(identity)
        personal = f"personal.{escape_glob(normalized)}"
        held.append((Grant(role="owner", pattern=personal), PERSONAL_POLICY))
        held.append((Grant(role="owner", pattern=f"{personal}.*"), PERSONAL_POLICY))
        if normalized in PLATFORM_IDENTITIES:
            # ORDER IS LOAD-BEARING: `can_perform_action` answers from the first
            # implicit grant whose pattern matches and does not look further, so
            # these have to precede the reader grants below or they would never
            # be reached.
            held.append(
                (Grant(role="writer", pattern="samples.*"), PLATFORM_MAINTENANCE_POLICY)
            )
    if identity:
        held.append((Grant(role="reader", pattern="samples.*"), AUTHENTICATED_READ_POLICY))
    return held


def _floor(identity: str | None) -> list[tuple[Grant, str]]:
    """Implicit grants that ADD to what a caller holds but never cap it.

    `can_perform_action` consults these only after the issued grants have
    failed, so an issued policy over the same pattern -- `writer` on
    `platform.*`, say -- is decided by that policy, and this can only turn a
    refusal into a READ. Signed-in identities only.
    """
    if is_anonymous(identity):
        return []
    return [(Grant(role="reader", pattern=f"{PLATFORM_WORKSPACE}.*"), PLATFORM_READ_POLICY)]


def implicit_access(
    resource: str, identity: str | None, *, include_floor: bool = True
) -> tuple[Grant, str] | None:
    """The implicit grant that decides `resource` for `identity`, and its label.

    The first implicit grant whose pattern covers `resource` -- the same one
    `can_perform_action` answers from -- or None when no implicit grant reaches
    it and the decision belongs to issued policies. Engine-private names are
    None too: no grant reaches them, implicit or otherwise.

    For the service that has to report WHY a read is allowed: the label is the
    rule that applied (`PERSONAL_POLICY`, `AUTHENTICATED_READ_POLICY`, ...), so
    no service re-derives it from the workspace name.

    FLOOR grants (`platform.*`) come last, after every capping one. They are
    evaluated after ISSUED grants too, which this function never sees: a
    service that wants to report the issued policy where one applies passes
    `include_floor=False`, looks for that policy, and asks again with the
    floor only if none covers the resource.
    """
    if resource.count(".") == 0 or is_engine_private(resource):
        return None
    candidates = _implicit(identity) + (_floor(identity) if include_floor else [])
    for held, label in candidates:
        if resource_matches(resource, held.pattern):
            return held, label
    return None


def implicitly_readable_workspaces(identity: str | None) -> frozenset[str]:
    """The workspaces in which `identity` can read something with no issued policy.

    Where a listing has to start for a caller whose token carries no policies
    -- an anonymous one above all. It is a superset: a workspace is named here
    when any of its resources is implicitly readable, so each dataset found
    still has to clear `implicit_access` (or `can_perform_action`) before it is
    shown.
    """
    return frozenset(
        normalize(held.pattern).split(".", 1)[0]
        for held, _label in _implicit(identity) + _floor(identity)
        if action_allowed_for_role(held.role, "READ")
    )


def workspace_roles(
    workspace: str, identity: str | None, grants: Iterable[Grant] = ()
) -> list[str]:
    """Every role `identity` holds anywhere in `workspace`, implicit grants first.

    For decisions about a workspace as a whole rather than one resource in it
    -- whether its `information_schema` is visible, and as what. Implicit
    grants come first, as they are evaluated first everywhere else; issued
    grants follow in the order given. Duplicates are kept: the order is the
    answer, and callers take the first role that permits what they need.

    An anonymous caller holds no role in a workspace through an issued grant:
    a policy issued to `ANONYMOUS_PRINCIPAL` publishes the data it names, not
    the workspace around it, so it must not open that workspace's
    `information_schema` -- the names of everything else in it -- to the open
    internet.
    """
    target = normalize(workspace)
    roles = [
        held.role
        for held, _label in _implicit(identity)
        if normalize(held.pattern).split(".", 1)[0] == target
    ]
    if is_anonymous(identity):
        return roles
    roles.extend(
        issued.role for issued in grants if normalize(issued.pattern).split(".", 1)[0] == target
    )
    roles.extend(
        held.role
        for held, _label in _floor(identity)
        if normalize(held.pattern).split(".", 1)[0] == target
    )
    return roles


def implicit_grants(identity: str | None) -> list[Grant]:
    """Grants every session holds without a policy being issued for them.

    These are hardcoded, not handed over by a policy store, so they never
    appear in a token's `policies` claim -- this is the single declaration of
    them, so a data-action check and a "what do I have access to" listing
    can't drift into disagreeing about what a caller implicitly holds.

    The identity is escaped into its pattern (see `escape_glob`): unlike an
    issued policy's pattern, this one is built around a value that was never
    validated as a pattern, so glob metacharacters in it must not widen the
    namespace the caller owns.

    An anonymous session (no identity) holds no personal namespace: there is
    no `personal.<nobody>` for it to own. It holds NO implicit grant: whatever
    it reads comes from policies issued to `ANONYMOUS_PRINCIPAL`, which are not
    implicit. `samples` needs a signed-in identity. The identity
    `ANONYMOUS_PRINCIPAL` is treated exactly as no identity.

    The personal namespace takes TWO patterns, because `fnmatch` does not
    treat `personal.alice.*` as covering `personal.alice` -- the trailing
    `.` is a literal that the bare collection name has nothing to match.
    Without the exact-name pattern an identity owns every dataset in their
    personal collection while holding nothing on the collection itself, and
    the engine's collection-level statements (CREATE COLLECTION, DROP
    COLLECTION, LOAD SAMPLE) all check the two-part name. Ordinary
    workspaces never hit this: an owner's `ws.*` does match `ws.collection`.
    The two patterns are disjoint -- no resource matches both -- so their
    order is not load-bearing.

    `public` holds NO implicit grant: it is an ordinary workspace, readable
    through the policies issued to `anonymous`, maintained through the owner
    policies issued to the platform identities.

    A platform identity (see `PLATFORM_IDENTITIES`) holds `writer` on
    `samples.*` rather than `reader`. Writer, not owner: these identities load
    and compact what is in it, and neither dropping one of those datasets nor
    granting anyone access to one is theirs to do.

    `demo` is reserved and holds NO implicit grant: it was the anonymous
    workspace until December 2026, and the name stays reserved so no one can
    claim it (old `/demo/...` links). Being reserved with nothing implicit,
    nothing in it is reachable by anyone.

    `samples.*` is readable by ANY SIGNED-IN IDENTITY and read-only, so anyone with an account can query a sample or fork one
    with `CREATE TABLE ... CLONE` without a policy being issued to them. A
    fork also needs CREATE on its target, which an anonymous session holds
    nowhere, so withholding `samples` from anonymous callers costs no fork.

    `samples` is NOT LISTED, and that follows from being here
    rather than from a second rule somewhere: implicit grants never appear in a
    token's `policies` claim, and odata.opteryx builds its service document --
    which is what draws Studio's catalog tree -- from that claim. `samples`
    deliberately is not: five scale factors of TPC-H would be forty datasets in
    the catalog of every account on the platform, forever, to be forked once.
    Someone who wants to look before forking can still `SELECT` from it.

    `platform.*` is readable by any signed-in identity, row-filtered to the
    caller's billing account (see `PLATFORM_WORKSPACE`). It is LAST, and it is
    a floor rather than a cap: `can_perform_action` reaches it only after the
    issued grants, so it never limits what a policy over `platform` confers.

    Each grant's reporting label is available through `implicit_access`.
    """
    return [held for held, _label in _implicit(identity) + _floor(identity)]


def role_permits_action(
    grants: Iterable[Grant],
    resource: str,
    action: str,
    *,
    identity: str | None,
    entitlements: Iterable[Entitlement] = (),
) -> bool:
    """Whether any grant in `grants` (plus the identity's implicit grants, plus
    any `entitlements` held) permits `action` on `resource`.

    `identity` is REQUIRED, with no default, so this cannot fail open by being
    called without one. An anonymous caller is stated, not assumed: pass
    `identity=None` (or `ANONYMOUS_PRINCIPAL`), and it is READ only. A caller
    that forgets the argument gets a TypeError, not a decision.

    A bare `resource` with no dot is treated as a local, in-session table:
    reading it is always allowed, nothing else is -- there is no workspace to
    check a policy against.

    Implicit grants (see `implicit_grants`) CAP what they cover: a resource
    inside `samples.` or the caller's own `personal.` namespace is
    answered there and does not fall through to `grants`. `public.` is not
    covered by any: it is decided by issued policies like any other workspace.

    Entitlements are consulted BEFORE both the cap and the issued grants, and
    this order is the whole point of them. They say who runs the OPERATIONS of
    a namespace, which is a decision above both -- above the cap, because
    `AUTOMATE` on `public.*` is otherwise reachable by nobody at all; and
    above an issued policy, because a workspace run by bots has no human owner
    to grant it. See `opteryx_access.entitlements` for what each name confers
    and why the table is short.

    An entitlement is additive, never subtractive: it can only turn a False
    into a True. What it cannot do is reach an engine-private name or confer
    policy administration -- both refused in `entitlement_permits`, whatever
    it was built from.
    """
    if resource.count(".") == 0:
        return action == "READ"

    # `$`-prefixed names are denied here, before a single grant is looked at,
    # and for every action and every identity including the platform ones.
    # `validate_pattern` already refuses to ISSUE a policy naming one, but that
    # is not the same guarantee: a pattern's `*` covers everything below it, so
    # an ordinary `ws.*` owner grant matches `ws.$anything`. Nothing is stored
    # under such a name today -- see ENGINE_PRIVATE_PREFIX in patterns.py for
    # why the reservation is made ahead of the need.
    if is_engine_private(resource):
        return False

    # An anonymous caller reads and does nothing else, whatever it was handed:
    # see `ANONYMOUS_PRINCIPAL`. Decided before any grant or entitlement is
    # looked at, so no stored policy and no service passing the wrong grants
    # can turn an anonymous request into a write.
    if is_anonymous(identity) and action != "READ":
        return False

    for entitlement in entitlements:
        if entitlement_permits(entitlement, resource, action):
            return True

    for implicit, _label in _implicit(identity):
        if resource_matches(resource, implicit.pattern):
            return action_allowed_for_role(implicit.role, action)

    # A RESERVED workspace is decided by implicit grants alone. No policy can be
    # issued over one (`validate_pattern`), so falling through to `grants` here
    # could only ever reach a policy that should not exist -- one written before
    # the name was reserved, or straight into the store. This used to hold only
    # by accident of every caller carrying an implicit reader grant that
    # matched first; an anonymous session no longer does, and a collection
    # name no `<ws>.<coll>.*` pattern covers would otherwise have been decided
    # by whatever the caller's grants said.
    if normalize(resource).split(".", 1)[0] in RESERVED_WORKSPACES:
        return False

    for grant in grants:
        if action_allowed_for_role(grant.role, action) and resource_matches(
            resource, grant.pattern
        ):
            return True

    # Floors last: they add to what the issued grants allow and never cap it.
    for floor, _label in _floor(identity):
        if action_allowed_for_role(floor.role, action) and resource_matches(
            resource, floor.pattern
        ):
            return True

    return False


def _role_permits_workspace_action(
    grants: Iterable[Grant],
    workspace: str,
    action: str = "ALTER",
    *,
    entitlements: Iterable[Entitlement] = (),
) -> bool:
    """Whether any grant in `grants` permits `action` at the whole-workspace level.

    Deliberately not `role_permits_action`: that function reads a name with no
    dots as a local table and short-circuits to READ-only, so a bare
    workspace name can never clear it there.

    A grant covers a workspace action only when it covers the workspace in
    full: `ws.*` (how ownership of a whole workspace is issued) qualifies, as
    does the bare name `ws`. A grant scoped to part of a workspace
    (`ws.coll.*`) does not -- stripped of its trailing `.*` it reduces to
    `ws.coll`, which is not the workspace itself.

    `entitlements` are checked by the identical rule, over the actions they
    confer instead of a role. Deliberately the same rule and not a laxer one:
    an entitlement is narrower authority than a role, so it must not reach a
    whole workspace from a pattern that would not have.
    """
    if is_engine_private(workspace):
        return False

    for entitlement in entitlements:
        if entitlement_permits_workspace_action(entitlement, workspace, action):
            return True

    for grant in grants:
        if not action_allowed_for_role(grant.role, action):
            continue
        covered = normalize(grant.pattern).removesuffix(".*")
        if resource_matches(workspace, covered):
            return True
    return False


def can_perform_action(
    grants: Iterable[Grant],
    resource: str,
    action: str,
    *,
    identity: str | None,
    entitlements: Iterable[Entitlement] = (),
    sudo_until: float | None = None,
) -> bool:
    """Whether this caller may perform `action` on `resource` now.

    `role_permits_action` decides the permission. If it allows a super action
    (`SUPER_ACTIONS`), the caller must also be in sudo mode: `sudo_until` is
    their token's claim of that name.

    Raises:
        SudoRequiredError: the caller's role allows it but they are not in sudo mode.
    """
    if not role_permits_action(
        grants, resource, action, identity=identity, entitlements=entitlements
    ):
        return False
    require_sudo(action, sudo_until)
    return True


def can_perform_workspace_action(
    grants: Iterable[Grant],
    workspace: str,
    action: str = "ALTER",
    *,
    entitlements: Iterable[Entitlement] = (),
    sudo_until: float | None = None,
) -> bool:
    """`can_perform_action` for a whole workspace, with the same sudo rule.

    Raises:
        SudoRequiredError: the caller's role allows it but they are not in sudo mode.
    """
    if not _role_permits_workspace_action(grants, workspace, action, entitlements=entitlements):
        return False
    require_sudo(action, sudo_until)
    return True


def require_sudo(action: str, sudo_until: float | None) -> None:
    """Raise if `action` needs sudo mode and the caller is not in it.

    For a service that decides the permission itself (`SERVICE_ACTIONS`). Ask it
    AFTER that decision: passing says nothing about whether the caller may.

    Raises:
        InvalidActionError: `action` is not one this package knows. A misspelt
            name would otherwise pass as an action that needs no sudo mode.
        SudoRequiredError: it is a super action and the caller is not in sudo mode.
    """
    if action not in ACTION_ROLES and action not in SERVICE_ACTIONS:
        raise InvalidActionError(f"unknown action {action!r}")
    if is_super(action) and not sudo_active(sudo_until):
        raise SudoRequiredError(action)


def can_administer_pattern(policies: Iterable[Policy], identity: str, pattern: str) -> bool:
    """Whether `identity` may grant and revoke access covering `pattern`.

    Holding a grantable role *somewhere* in the workspace is not enough: a
    grantor who owns `billing.*` must not be able to mint grants on an
    unrelated pattern like `ops.*` they have no authority over. Their own
    policy has to cover (via `resource_matches`) the pattern being granted,
    updated, or deleted, so authority can't escalate outside the scope they
    were actually given.

    `policies` may be pre-filtered to `identity` by the caller -- the
    principal is checked here regardless, so that a store which filters
    wrongly cannot widen who is treated as the grantor. Both sides are
    normalized, so a policy stored before principals were casefolded still
    resolves to the identity it was meant for.
    """
    if not pattern:
        return False
    if is_engine_private(pattern):
        return False
    if is_anonymous(identity):
        return False
    identity = normalize(identity)
    for policy in policies:
        if normalize(policy.principal) != identity:
            continue
        if action_allowed_for_role(policy.role, "GRANT") and resource_matches(
            pattern, policy.pattern
        ):
            return True
    return False


def has_workspace_access(policies: Iterable[Policy], identity: str) -> bool:
    """Whether `identity` holds a policy that can administer anything here.

    `policies` is expected to already be scoped to one workspace (i.e. the
    result of listing that workspace's policy store). Weaker than
    `can_administer_pattern`: this proves only that such a policy exists, not
    that it covers a specific pattern. Use it for "may view this workspace's
    policy list" and "may export its effective-permissions map"; use
    `can_administer_pattern` before mutating any specific policy.
    """
    if is_anonymous(identity):
        return False
    identity = normalize(identity)
    for policy in policies:
        if normalize(policy.principal) == identity and action_allowed_for_role(
            policy.role, "GRANT"
        ):
            return True
    return False
