"""Resource patterns: what they may look like, and how they match.

A pattern names data as `workspace[.collection[.dataset[...]]]`. Segments are
dot-separated, and each one written is either a literal name or `*`. The
workspace segment must always be literal: a policy has to say which workspace
it applies to, so there is no such thing as a grant over everything.

A `*` matches EVERYTHING BELOW IT, not one segment: `analytics.*` covers
`analytics.sales` and `analytics.sales.q1` alike. That is the intent -- a
grant over a workspace is a grant over what is in it -- but it means a pattern
is a subtree, and reading `*` as "one level" understates what a policy confers.

Names are lowercase. Patterns are normalized when validated and both sides
are normalized again when matched, so matching is case-insensitive and
decided identically on every platform -- unlike `fnmatch.fnmatch`, which
folds case according to the OS it runs on.

Because a segment is either `*` or a fully literal name, there are no partial
globs (`pub*`) to reason about: a pattern either names a workspace exactly or
is rejected. That is what lets the reserved-workspace check below be a plain
membership test rather than a match against every reserved name.
"""

import fnmatch
import re

from opteryx_access.exceptions import InvalidPatternError

# A segment that stands for any single name.
WILDCARD_SEGMENT = "*"

# A literal segment: lowercase alphanumerics and underscores, starting with a
# letter. Anything else -- leading digits, punctuation, spaces, glob
# metacharacters other than a whole-segment `*` -- is not a name we issue.
_LITERAL_SEGMENT = re.compile(r"^[a-z][a-z0-9_]*$")

# Characters that would make a principal match more than one identity.
_GLOB_CHARACTERS = "*?["

# Workspaces that are never grantable through a policy -- access to them is
# decided by `implicit_grants` instead of the access-policy documents this
# package manages: owner-only for "personal", a reader grant for every
# signed-in identity on "samples", and nothing at all for "demo" -- the
# anonymous workspace until December 2026, kept reserved so the name cannot be
# claimed.
#
# "public" is NOT reserved: it is an ordinary workspace whose access comes from
# issued policies (`anonymous` reader on `public.*`, an owner policy for the
# identities that maintain it). It holds no implicit grant in `checks._implicit`.
RESERVED_WORKSPACES: tuple[str, ...] = ("personal", "samples", "demo")

# Synthetic per-workspace collection generated on the fly for whoever already
# has access to that workspace. It has no real catalog entry of its own, so it
# can't be granted as an independent resource.
INFORMATION_SCHEMA_COLLECTION = "information_schema"

# Each workspace's fieldnotes, as grants see them: fieldnote `{name}` in
# workspace `{ws}` is the resource `{ws}.fieldnotes.{name}` (`fieldnote_resource`).
# A fieldnote is not data -- it is stored at `{ws}/$fieldnotes/items/{name}` and
# served by control.opteryx -- but naming it here lets an owner publish one the
# same way they publish a dataset, e.g. `GRANT READ ON ... opteryx.fieldnotes.
# benchmarks TO anonymous`. RESERVED: no real collection may take this name, or
# a grant meant for its data would open fieldnotes too (and the reverse).
#
# Consequences of sharing the data namespace, chosen deliberately:
#   * a grant on the whole workspace (`ws.*`) covers its fieldnotes;
#   * `ws.fieldnotes.*` covers every fieldnote in `ws`;
#   * a fieldnote whose name is not a literal segment (a hyphen, a leading
#     digit: `wrenchy-bench`) cannot be named on its own, only reached by
#     `ws.fieldnotes.*` or `ws.*`. Its resource name is still exact, so
#     matching is unaffected; only issuing a single-fieldnote policy is.
FIELDNOTES_COLLECTION = "fieldnotes"

# `$` is reserved for engine-private names, and no grant may reach one.
#
# Nothing is stored under such a name today. Declared relationships -- the case
# that prompted this -- live in a `relationships` subcollection on the dataset
# document in the catalog, which is not in the resource namespace these
# patterns describe, and so was never reachable by a grant to begin with. This
# is a reservation, not the closing of a live hole: it exists so that anything
# later placed under a `$` name is unreachable from the moment it lands rather
# than depending on someone remembering to deny it then.
#
# It has to be a DENY consulted before any grant, not merely the absence of a
# matching one: a pattern's `*` covers everything below it, so an ordinary
# `ws.*` owner grant would match `ws.$anything` perfectly well. See
# `is_engine_private`.
ENGINE_PRIVATE_PREFIX = "$"


def normalize(value: str) -> str:
    """Casefold and trim `value` for comparison or storage."""
    return value.strip().lower()


def escape_glob(value: str) -> str:
    """Neutralize glob metacharacters in `value` so it matches literally.

    Used when a pattern is built around something that is not itself a
    pattern -- an identity, say -- so that metacharacters in it cannot widen
    what the resulting pattern covers.
    """
    return value.replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")


def resource_matches(resource: str, pattern: str) -> bool:
    """Whether `pattern` covers `resource`, case-insensitively.

    Both sides are normalized first, then compared with `fnmatchcase` -- the
    case-sensitive matcher over already-casefolded values, which is how the
    result stays identical across platforms.
    """
    return fnmatch.fnmatchcase(normalize(resource), normalize(pattern))


def is_engine_private(resource: str) -> bool:
    """Whether `resource` names engine-private storage, which no grant reaches.

    True if ANY segment starts with `ENGINE_PRIVATE_PREFIX`, not just the
    collection: a resource is denied on the strength of how it is spelled, and
    checking one position would leave the others to chance.

    This exists because refusing to ISSUE a policy over a `$` name is not
    enough on its own. A pattern's `*` covers everything below it, so an
    ordinary workspace grant of `ws.*` matches `ws.$anything` perfectly well,
    and a deny consulted first is what makes the reservation hold for names
    that do not exist yet.
    """
    return any(
        segment.startswith(ENGINE_PRIVATE_PREFIX) for segment in normalize(resource).split(".")
    )


def fieldnote_resource(workspace: str, name: str) -> str:
    """The resource name grants match fieldnote `name` in `workspace` against.

    Takes the stored names as they are (the store keys are already lowercase);
    it is a name to MATCH, never a pattern to issue -- see `FIELDNOTES_COLLECTION`.
    """
    return f"{workspace}.{FIELDNOTES_COLLECTION}.{name}"


def validate_principal(principal: str) -> str:
    """Check `principal` names one individual, returning it normalized.

    Policies are issued to named individuals. There is no wildcard principal
    and no group principal: a grant everyone holds is not something any
    listing surfaces as unusual, and groups are a thing we may add later as
    their own concept rather than by overloading this field with a pattern.

    Identities are casefolded, so `XB500` and `xb500` are one principal rather
    than two people who each hold half the access. Everything that stores or
    looks up a principal goes through here or `normalize`, so the write side
    and the read side agree on the spelling -- normalizing on write alone
    would mean a lookup for `xb500` silently missing a stored `XB500`.

    Raises:
        InvalidPatternError: if `principal` is empty or is not a single
            named identity.
    """
    identity = normalize(principal)
    if not identity:
        raise InvalidPatternError("a policy must name the principal it is granted to")

    if any(character in identity for character in _GLOB_CHARACTERS):
        raise InvalidPatternError(
            f"principal {principal!r} is not allowed: a policy is granted to one named "
            "individual, not to a pattern matching several"
        )

    return identity


def _validate_pattern_shape(pattern: str) -> list[str]:
    """The rules every pattern obeys, whatever it will be used for.

    Shared by `validate_pattern` and `validate_entitlement_pattern` so the two
    cannot drift on what a name may look like. Returns the normalized
    segments; the caller adds whatever further rule its own use has.

    Enforces, in order: a non-empty pattern; no engine-private name (`$...`,
    which the generic segment rule would also reject, but with a message that
    does not say why); every segment either `*` or a literal name (which
    rejects empty segments like `a..b`, leading digits, and stray
    punctuation); a literal workspace segment; and no pattern over
    `information_schema`.

    Raises:
        InvalidPatternError: with a message naming which rule was broken.
    """
    normalized = normalize(pattern)
    if not normalized:
        raise InvalidPatternError("a policy must name the resources it applies to")

    if is_engine_private(normalized):
        raise InvalidPatternError(
            f"pattern {pattern!r} is not allowed: names beginning with "
            f"{ENGINE_PRIVATE_PREFIX!r} are engine-private storage and are not grantable to "
            "anyone"
        )

    segments = normalized.split(".")
    for segment in segments:
        if segment == WILDCARD_SEGMENT:
            continue
        if not _LITERAL_SEGMENT.fullmatch(segment):
            raise InvalidPatternError(
                f"pattern {pattern!r} is not allowed: {segment!r} is not a usable name -- each "
                "part must be '*' or start with a letter and use only letters, digits, and "
                "underscores"
            )

    if segments[0] == WILDCARD_SEGMENT:
        raise InvalidPatternError(
            f"pattern {pattern!r} is not allowed: a policy must name the workspace it applies "
            "to, so the first part cannot be '*'"
        )

    if len(segments) > 1 and segments[1] == INFORMATION_SCHEMA_COLLECTION:
        raise InvalidPatternError(
            f"pattern {pattern!r} is not allowed: {INFORMATION_SCHEMA_COLLECTION!r} is a "
            "virtual per-workspace resource and cannot be granted independently"
        )

    return segments


def validate_pattern(pattern: str) -> str:
    """Check `pattern` is a usable POLICY pattern, returning it normalized.

    Everything in `_validate_pattern_shape`, plus the rule specific to
    policies: the workspace must not be a reserved one. Access to a reserved
    workspace is decided by a mechanism other than the access-policy
    documents this package manages -- and, for the automation actions inside
    one, by an entitlement (see `opteryx_access.entitlements`), which is why
    that check lives here rather than in the shared shape.

    Raises:
        InvalidPatternError: with a message naming which rule was broken.
    """
    segments = _validate_pattern_shape(pattern)

    workspace = segments[0]
    if workspace in RESERVED_WORKSPACES:
        raise InvalidPatternError(
            f"pattern {pattern!r} is not allowed: the {workspace!r} workspace cannot be "
            "granted through a policy"
        )

    return ".".join(segments)


def validate_workspace(workspace: str) -> str:
    """Check `workspace` is a usable workspace name exactly as given, returning it.

    One literal segment, and not a reserved workspace. Checked as given, NOT
    normalized: a workspace name is a store key, and anything normalization
    would change (`Victim`, a Kelvin sign that lowercases to `k`, padding)
    names a different key than the pattern built from it. That mismatch is the
    takeover: an owner policy filed under the key `victim.*` or `Victim`
    carries a pattern that matches every resource in `victim`, while `victim`'s
    own policy collection never sees it. So such a name is refused, never
    cleaned up.

    Raises:
        InvalidPatternError: if `workspace` is not one literal name, or is reserved.
    """
    if not _LITERAL_SEGMENT.fullmatch(workspace):
        raise InvalidPatternError(
            f"workspace {workspace!r} is not allowed: a workspace name must start with a "
            "lowercase letter and use only lowercase letters, digits, and underscores"
        )

    if workspace in RESERVED_WORKSPACES:
        raise InvalidPatternError(
            f"workspace {workspace!r} is not allowed: it is reserved and cannot hold policies"
        )

    return workspace


def validate_workspace_pattern(workspace: str, pattern: str) -> str:
    """Check `pattern` is a usable policy pattern inside `workspace`, returning
    it normalized.

    The guard every policy writer goes through before a policy is filed under
    `workspace`: the store key must be a valid workspace name, and the pattern
    must not reach outside it. Without the second half, a policy written under
    one workspace's key can carry a pattern naming another workspace, and
    whatever mints tokens from stored policies honours the pattern, not the key.

    Raises:
        InvalidPatternError: if `workspace` fails `validate_workspace`, `pattern`
            fails `validate_pattern`, or `pattern` names a different workspace.
    """
    workspace = validate_workspace(workspace)
    pattern = validate_pattern(pattern)
    if pattern.split(".", 1)[0] != workspace:
        raise InvalidPatternError(
            f"pattern {pattern!r} is not allowed in workspace {workspace!r}: a policy can "
            "only cover resources in the workspace it is stored in"
        )
    return pattern


def validate_entitlement_pattern(pattern: str) -> str:
    """Check `pattern` is a usable ENTITLEMENT pattern, returning it normalized.

    `_validate_pattern_shape` and nothing more. An entitlement is deliberately
    allowed over a reserved workspace -- covering `public.*` is most of the
    reason entitlements exist, since that is precisely the namespace no policy
    can reach and where the platform's own tasks and triggers live. Everything
    else a pattern must be, it must still be here: `$`-prefixed names stay
    unreachable, and `information_schema` stays ungrantable, because neither
    of those reservations is about who is asking.
    """
    return ".".join(_validate_pattern_shape(pattern))


def pattern_segments(pattern: str) -> tuple[str, str | None, str | None]:
    """Split a pattern into (workspace, collection, dataset)."""
    parts = normalize(pattern).split(".", 2)
    workspace = parts[0] if parts else ""
    collection = parts[1] if len(parts) > 1 else None
    dataset = parts[2] if len(parts) > 2 else None
    return workspace, collection, dataset


def is_literal_segment(segment: str | None) -> bool:
    """True if `segment` names one resource exactly rather than standing for any."""
    return bool(segment) and segment != WILDCARD_SEGMENT


def pattern_level(pattern: str) -> str | None:
    """The object level a pattern addresses: 'workspace', 'collection',
    'dataset', or None when it fits none of them.

    This is the mapping the SQL surface's object kinds use -- `GRANT ... ON
    WORKSPACE w` issues `w.*`, `ON COLLECTION w.c` issues `w.c.*`, `ON
    DATASET w.c.d` issues `w.c.d` -- read back from the pattern, so a listing
    can label each stored policy the way it would be spoken. A bare literal
    (`w`, `w.c`) addresses the same object as its `.*` form, just without the
    subtree, so it carries the same label.

    Patterns that name no single object -- a wildcard mid-pattern (`w.*.d`),
    or something deeper than a dataset -- have no level and return None. They
    cannot be issued by the SQL surface, but a stored policy predating it can
    still look like anything `validate_pattern` accepts, and a listing must
    label only what it can label truthfully.
    """
    segments = normalize(pattern).split(".")
    if not is_literal_segment(segments[0]):
        return None

    if len(segments) == 1:
        return "workspace"
    if len(segments) == 2:
        if segments[1] == WILDCARD_SEGMENT:
            return "workspace"
        return "collection"
    if len(segments) == 3 and is_literal_segment(segments[1]):
        if segments[2] == WILDCARD_SEGMENT:
            return "collection"
        return "dataset"
    return None
