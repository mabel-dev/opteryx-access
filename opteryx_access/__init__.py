"""Permission checks and grant/revoke for the Opteryx platform.

An embedded library, not a service: every consumer imports this and calls it
in-process, against whatever policies it already has in hand (a JWT's
`policies` claim, or a `PolicyStore` it constructs). There is no
`opteryx-access` HTTP surface and this package makes no network calls itself
other than through the storage adapter a caller chooses to use.

Quick reference:

    from opteryx_access import Grant, action_allowed_for_role, can_perform_action

    grants = [Grant(role="writer", pattern="analytics.sales.*")]
    can_perform_action(grants, "analytics.sales.q1", "DELETE", identity="bob")  # True

    from opteryx_access import Policy, PolicyStore, grant, revoke, grants_for_principal
    from opteryx_access.adapters.firestore import FirestorePolicyStore

    store = FirestorePolicyStore(db)
    policy_id = grant(store, actor="alice", workspace="analytics",
                       principal="bob", role="writer", pattern="analytics.sales.*")
    revoke(store, actor="alice", workspace="analytics", policy_id=policy_id)

    # fetching what a principal holds, to hand to can_perform_action above:
    grants = grants_for_principal(store, workspace="analytics", identity="bob")

Authority that does not fit the reader/writer/owner ladder -- running the
operations of a workspace rather than reading its data -- arrives as a named,
scoped ENTITLEMENT from the platform's identity system
(`automation_admin::acme`); `opteryx_access.entitlements` declares what each
kind confers.

"May this identity administer grants here?" and "may this role perform this
action on this resource?" are separate questions -- see `opteryx_access.checks`,
which implements each over the input it needs.
"""

from opteryx_access.actions import ACTION_ROLES
from opteryx_access.actions import DATA_ACTIONS
from opteryx_access.actions import POLICY_ADMINISTRATION_ACTIONS
from opteryx_access.actions import SERVICE_ACTIONS
from opteryx_access.actions import SUPER_ACTIONS
from opteryx_access.actions import action_allowed_for_role
from opteryx_access.actions import allowed_roles
from opteryx_access.actions import is_super
from opteryx_access.actions import sudo_active
from opteryx_access.audit import AUDIT_LOGGER_NAME
from opteryx_access.audit import set_audit_sink
from opteryx_access.capability import PermissionsCapability
from opteryx_access.capability import capability
from opteryx_access.checks import ANONYMOUS_PRINCIPAL
from opteryx_access.checks import AUTHENTICATED_READ_POLICY
from opteryx_access.checks import GLOBAL_UNAUTHENTICATED_READ_POLICY
from opteryx_access.checks import PERSONAL_POLICY
from opteryx_access.checks import PLATFORM_IDENTITIES
from opteryx_access.checks import PLATFORM_MAINTENANCE_POLICY
from opteryx_access.checks import PLATFORM_READ_POLICY
from opteryx_access.checks import PLATFORM_WORKSPACE
from opteryx_access.checks import VIRTUAL_INFORMATION_SCHEMA_POLICY
from opteryx_access.checks import can_administer_pattern
from opteryx_access.checks import can_perform_action
from opteryx_access.checks import can_perform_workspace_action
from opteryx_access.checks import has_workspace_access
from opteryx_access.checks import implicit_access
from opteryx_access.checks import implicit_grants
from opteryx_access.checks import implicitly_readable_workspaces
from opteryx_access.checks import is_anonymous
from opteryx_access.checks import require_sudo
from opteryx_access.checks import workspace_roles
from opteryx_access.entitlements import ENTITLEABLE_ACTIONS
from opteryx_access.entitlements import ENTITLEMENT_KINDS
from opteryx_access.entitlements import SCOPE_SEPARATOR
from opteryx_access.entitlements import entitlement_kinds
from opteryx_access.entitlements import entitlement_permits
from opteryx_access.entitlements import entitlement_permits_workspace_action
from opteryx_access.entitlements import parse_entitlement_claim
from opteryx_access.entitlements import parse_entitlement_name
from opteryx_access.entitlements import resolve_entitlements
from opteryx_access.entitlements import scope_pattern
from opteryx_access.entitlements import validate_entitlement_actions
from opteryx_access.exceptions import AccessDeniedError
from opteryx_access.exceptions import InvalidActionError
from opteryx_access.exceptions import InvalidPatternError
from opteryx_access.exceptions import InvalidRoleError
from opteryx_access.exceptions import OpteryxAccessError
from opteryx_access.exceptions import PolicyConflictError
from opteryx_access.exceptions import PolicyNotFoundError
from opteryx_access.exceptions import PolicyStoreRequiredError
from opteryx_access.exceptions import PolicyStoreUnavailableError
from opteryx_access.exceptions import SelfAccessError
from opteryx_access.exceptions import SudoRequiredError
from opteryx_access.exceptions import WorkspaceAlreadyBootstrappedError
from opteryx_access.grants import bootstrap_workspace
from opteryx_access.grants import find_conflict
from opteryx_access.grants import grant
from opteryx_access.grants import grants_for_principal
from opteryx_access.grants import owned_by
from opteryx_access.grants import revoke
from opteryx_access.grants import revoke_grant
from opteryx_access.grants import update_grant
from opteryx_access.models import Entitlement
from opteryx_access.models import Grant
from opteryx_access.models import Policy
from opteryx_access.models import parse_policy_claim
from opteryx_access.patterns import FIELDNOTES_COLLECTION
from opteryx_access.patterns import RESERVED_WORKSPACES
from opteryx_access.patterns import fieldnote_resource
from opteryx_access.patterns import pattern_level
from opteryx_access.patterns import resource_matches
from opteryx_access.patterns import validate_entitlement_pattern
from opteryx_access.patterns import validate_pattern
from opteryx_access.patterns import validate_principal
from opteryx_access.patterns import validate_workspace
from opteryx_access.patterns import validate_workspace_pattern
from opteryx_access.roles import ROLES
from opteryx_access.roles import is_valid_role
from opteryx_access.roles import role_outranks_or_equals
from opteryx_access.store import PolicyStore
from opteryx_access.visibility import DATA_ADMIN_ENTITLEMENT
from opteryx_access.visibility import DENY_ALL_ACCOUNT
from opteryx_access.visibility import EVERY_ACCOUNT
from opteryx_access.visibility import OWN_ROWS_COLUMN
from opteryx_access.visibility import OWN_ROWS_NAMESPACE
from opteryx_access.visibility import ROW_FILTER_COLUMN
from opteryx_access.visibility import ROW_FILTER_EXEMPT_BILLING_ACCOUNTS
from opteryx_access.visibility import ROW_FILTER_EXEMPT_IDENTITIES
from opteryx_access.visibility import ROW_FILTERED_NAMESPACE
from opteryx_access.visibility import is_row_filter_exempt
from opteryx_access.visibility import visibility_filters

__all__ = [
    "ACTION_ROLES",
    "ANONYMOUS_PRINCIPAL",
    "AUDIT_LOGGER_NAME",
    "AUTHENTICATED_READ_POLICY",
    "DATA_ACTIONS",
    "DATA_ADMIN_ENTITLEMENT",
    "DENY_ALL_ACCOUNT",
    "ENTITLEABLE_ACTIONS",
    "ENTITLEMENT_KINDS",
    "EVERY_ACCOUNT",
    "FIELDNOTES_COLLECTION",
    "GLOBAL_UNAUTHENTICATED_READ_POLICY",
    "OWN_ROWS_COLUMN",
    "OWN_ROWS_NAMESPACE",
    "PERSONAL_POLICY",
    "PLATFORM_IDENTITIES",
    "PLATFORM_MAINTENANCE_POLICY",
    "PLATFORM_READ_POLICY",
    "PLATFORM_WORKSPACE",
    "POLICY_ADMINISTRATION_ACTIONS",
    "RESERVED_WORKSPACES",
    "ROLES",
    "ROW_FILTERED_NAMESPACE",
    "ROW_FILTER_COLUMN",
    "ROW_FILTER_EXEMPT_BILLING_ACCOUNTS",
    "ROW_FILTER_EXEMPT_IDENTITIES",
    "SCOPE_SEPARATOR",
    "VIRTUAL_INFORMATION_SCHEMA_POLICY",
    "AccessDeniedError",
    "Entitlement",
    "Grant",
    "InvalidActionError",
    "InvalidPatternError",
    "InvalidRoleError",
    "OpteryxAccessError",
    "PermissionsCapability",
    "Policy",
    "PolicyConflictError",
    "PolicyNotFoundError",
    "PolicyStore",
    "PolicyStoreRequiredError",
    "PolicyStoreUnavailableError",
    "SERVICE_ACTIONS",
    "SUPER_ACTIONS",
    "SelfAccessError",
    "SudoRequiredError",
    "WorkspaceAlreadyBootstrappedError",
    "action_allowed_for_role",
    "allowed_roles",
    "is_super",
    "sudo_active",
    "bootstrap_workspace",
    "can_administer_pattern",
    "can_perform_action",
    "can_perform_workspace_action",
    "capability",
    "entitlement_kinds",
    "entitlement_permits",
    "entitlement_permits_workspace_action",
    "fieldnote_resource",
    "find_conflict",
    "grant",
    "grants_for_principal",
    "has_workspace_access",
    "implicit_access",
    "implicit_grants",
    "implicitly_readable_workspaces",
    "is_anonymous",
    "is_row_filter_exempt",
    "is_valid_role",
    "owned_by",
    "parse_entitlement_claim",
    "parse_entitlement_name",
    "parse_policy_claim",
    "pattern_level",
    "require_sudo",
    "resolve_entitlements",
    "resource_matches",
    "revoke",
    "revoke_grant",
    "role_outranks_or_equals",
    "scope_pattern",
    "set_audit_sink",
    "update_grant",
    "validate_entitlement_actions",
    "validate_entitlement_pattern",
    "validate_pattern",
    "validate_principal",
    "validate_workspace",
    "validate_workspace_pattern",
    "visibility_filters",
    "workspace_roles",
]
