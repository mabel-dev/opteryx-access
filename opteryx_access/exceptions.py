"""Exceptions raised by permission checks and grant/revoke operations.

Deliberately not `HTTPException` or anything else framework-shaped: this
library is embedded into services with different transports (FastAPI routes,
the query engine's execution phase), so it raises plain exceptions and lets
each caller translate to whatever its own boundary expects.
"""


class OpteryxAccessError(Exception):
    """Base class for every exception this package raises."""


class InvalidRoleError(OpteryxAccessError):
    """A role outside `opteryx_access.roles.ROLES` was supplied."""


class InvalidPatternError(OpteryxAccessError):
    """A resource pattern violates the wildcard-principal or reserved-resource rule."""


class SelfAccessError(OpteryxAccessError):
    """An actor tried to grant, modify, or revoke their own access.

    Self-service changes to one's own policy aren't auditable the same way a
    second party approving them is -- this is a deliberate platform rule, not
    an accident of the reference implementation it was ported from.
    """


class AccessDeniedError(OpteryxAccessError):
    """The actor lacks administrative authority over the pattern in question."""


class SudoRequiredError(OpteryxAccessError):
    """The caller may do this, but has to enter sudo mode first.

    Raised only once their role has been found to allow the action, so nobody is
    asked for a code they could not use. An exception rather than `False` so
    that a service can tell it from "you may not", and so that one which has not
    learned about it refuses the action instead of allowing it.
    """

    def __init__(self, action: str) -> None:
        super().__init__(f"{action} needs sudo mode")
        self.action = action


class PolicyConflictError(OpteryxAccessError):
    """The requested grant duplicates or is made redundant by an existing policy."""


class PolicyNotFoundError(OpteryxAccessError):
    """No policy exists with the given id in the given workspace."""


class WorkspaceAlreadyBootstrappedError(OpteryxAccessError):
    """`bootstrap_workspace` was called on a workspace that already has policies."""


class PolicyStoreUnavailableError(OpteryxAccessError):
    """A lazily-constructed policy store could not reach its backend.

    Raised when a store built over a factory (see `FirestorePolicyStore`'s
    `db_factory`) asks for its client and gets None. Deliberately not an
    access answer: the caller asked about or acted on policies and got no
    backend at all, which must never flatten into "denied" - and even less
    into "allowed".
    """


class PolicyStoreRequiredError(OpteryxAccessError):
    """A check about another principal was asked of a capability with no store.

    Raised rather than answered `False`. The caller asked whether somebody may
    do something and got no answer at all, which is not the same as being told
    no -- and a permission check that quietly returns "denied" because it could
    not read anything is how a check stops meaning what it says.
    """


class InvalidActionError(OpteryxAccessError):
    """An action name is unknown, or is not one an entitlement may confer.

    Separate from `InvalidRoleError` because an entitlement names actions
    rather than a role -- see `opteryx_access.entitlements`. Raised at import
    time if `ENTITLEMENT_KINDS` declares something unusable, which is the
    only place this package builds an entitlement.
    """
