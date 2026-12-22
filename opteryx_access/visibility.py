"""Row-level visibility: which rows of `platform.*` a caller sees.

The other half of the `platform.*` floor grant (`opteryx_access.checks`,
`PLATFORM_WORKSPACE`): any signed-in identity may READ every relation in the
platform workspace, and the rows it gets back are the ones whose
`billing_account` is the caller's own. The grant and this filter are one
decision. Both are declared here so that every door the engine is reached
through -- odata, flight, the jobs estimator, the worker -- asks the same
function instead of carrying a copy that can drift.

The engine applies `visibility_filters=` by relation name and returns any
relation NOT named in the dict UNFILTERED. So this is fail-open by
construction, and is written to fail closed:

- The key is a PATTERN (`platform.*`), which opteryx-core fnmatches, so a
  relation that does not exist yet is filtered the day it is created.
- A caller whose account is unknown gets a predicate that matches nothing
  (`DENY_ALL_ACCOUNT`), never `{}`.
- Every relation in `platform.*` must carry a `billing_account` column. One
  that does not raises ColumnNotFoundError when read through the filter --
  loud, not a leak.

The predicate goes on whatever the scan touches, views included: a view
expands and its underlying relations are filtered as they are read, so
filtering is applied at the base tables and materialized views, where the
column is real.
"""

from collections.abc import Iterable

from opteryx_access.checks import PLATFORM_WORKSPACE
from opteryx_access.patterns import normalize

# Every relation the row filter applies to. One namespace, not a list.
ROW_FILTERED_NAMESPACE = f"{PLATFORM_WORKSPACE}.*"

# The column every relation in `ROW_FILTERED_NAMESPACE` carries.
ROW_FILTER_COLUMN = "billing_account"

# The `billing_account` value of a row that belongs to EVERY account: reference
# data every account may read, the standard rate cards in
# `platform.pricing.rate_card` above all (a negotiated card carries its own
# account). Every non-exempt caller sees rows with their own account OR this.
#
# `*` because it can never be a billing account: account ids are generated
# alphanumerics, and a workspace or identity name -- which the event stream
# writes into the column for storage samples -- cannot contain it. Compared
# with `Eq`, so it is a literal, not a glob.
EVERY_ACCOUNT = "*"

# Relations whose rows belong to ONE PERSON in the account, not to the account:
# what each identity ran, SQL text included. Being in the same account is not
# enough to read them, whatever the caller's role in it.
#
# A pattern for the same reason as the namespace: a relation added to the
# collection is covered the day it is created, and must carry `submitted_by`.
# The engine applies every key a relation matches, so this narrows the account
# filter and never replaces it.
OWN_ROWS_NAMESPACE = f"{PLATFORM_WORKSPACE}.activity.*"

# The column every relation in `OWN_ROWS_NAMESPACE` carries.
OWN_ROWS_COLUMN = "submitted_by"

# The entitlement (as issued by the identity system) that lifts the filter:
# holders see every account's rows -- platform health, support.
DATA_ADMIN_ENTITLEMENT = "data_admin"

# Identities whose queries are NOT filtered, because they compute over every
# account by definition. Keyed on the IDENTITY, never on the billing account:
# both bill to the house account `opteryx`, and exempting that account would
# exempt every house user.
#
# - `opteryx_runner` runs the refresh of the materialized views in
#   `platform.billing.*`. A materialized view is read by every tenant through
#   their own filter, so it must be BUILT from every account's rows. Losing
#   this exemption on 2026-11-17 rebuilt the billing views from the house
#   account's rows alone.
# - `xb500` runs the spend check and the monthly invoice run, which read
#   `charges_daily` for every account.
ROW_FILTER_EXEMPT_IDENTITIES: frozenset[str] = frozenset({"opteryx_runner", "xb500"})

# Billing accounts whose jobs are not filtered. Only `federator`, the account
# the platform's maintenance jobs billed to before `opteryx_runner` took over
# the refreshes (Sep 2026); kept so that its remaining jobs are not truncated
# the way the refreshes once were. Retire with `federator`.
ROW_FILTER_EXEMPT_BILLING_ACCOUNTS: frozenset[str] = frozenset({"federator"})

# A value no billing account or identity can hold, so the filter matches nothing.
#
# Not an empty predicate list: opteryx documents `[]` as "no rows visible", but
# builds it as an `Eq(True, False)` literal comparison the c-native engine
# cannot compile, so a caller gets a 500 instead of an empty result. A NUL byte
# cannot occur in a JWT claim or a Firestore id, so nothing collides with this.
DENY_ALL_ACCOUNT = "\x00__deny_all__"

# Some issuers namespace entitlement names; accept either spelling.
_ENTITLEMENT_URN_PREFIX = "urn:opteryx:entitlement:"


def _bare(name: str) -> str:
    name = str(name).strip()
    return name.removeprefix(_ENTITLEMENT_URN_PREFIX)


def is_row_filter_exempt(
    *,
    identity: str | None,
    billing_account: str | None,
    entitlements: Iterable[str] = (),
) -> bool:
    """Whether this caller reads `platform.*` unfiltered."""
    if any(_bare(name) == DATA_ADMIN_ENTITLEMENT for name in entitlements or ()):
        return True
    if identity and normalize(identity) in ROW_FILTER_EXEMPT_IDENTITIES:
        return True
    return bool(billing_account) and billing_account in ROW_FILTER_EXEMPT_BILLING_ACCOUNTS


def visibility_filters(
    *,
    identity: str | None,
    billing_account: str | None,
    entitlements: Iterable[str] = (),
) -> dict[str, list[tuple[str, str, str]]]:
    """The `visibility_filters=` to run a query with, for this caller.

    `identity` is the session's identity (None for anonymous), `billing_account`
    the account the caller bills to (the token's `billing_account` claim, or the
    job document's copy of it), `entitlements` the bare entitlement names.

    Keyword-only and with no defaults for the first two, so a caller cannot
    forget the account and get the exempt answer.

    Returns `{}` for an exempt caller (see `is_row_filter_exempt`), otherwise
    `{ROW_FILTERED_NAMESPACE: [[(col, "Eq", account)], [(col, "Eq", EVERY_ACCOUNT)]]}`
    -- the caller's rows or every account's -- with `DENY_ALL_ACCOUNT` as the
    account when it is unknown, and `OWN_ROWS_NAMESPACE` narrowed further to the
    rows the caller submitted (none, when the identity is unknown). A caller with no account still sees the rows
    belonging to every account (the standard rate cards), which is no one's.
    """
    if is_row_filter_exempt(
        identity=identity, billing_account=billing_account, entitlements=entitlements
    ):
        return {}
    account = (billing_account or "").strip() or DENY_ALL_ACCOUNT
    # Disjunctive normal form: each inner list is one clause, the rows served
    # are those passing ANY clause.
    return {
        ROW_FILTERED_NAMESPACE: [
            [(ROW_FILTER_COLUMN, "Eq", account)],
            [(ROW_FILTER_COLUMN, "Eq", EVERY_ACCOUNT)],
        ],
        OWN_ROWS_NAMESPACE: [
            [(OWN_ROWS_COLUMN, "Eq", (identity or "").strip() or DENY_ALL_ACCOUNT)],
        ],
    }
