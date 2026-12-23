from collections.abc import Collection
from enum import Flag
from functools import reduce
from operator import or_


class AllowLegitimateCharacters(Flag):
    """The caller vouches that a use of a suspicious character is legitimate in their input.

    Each scanner that grants such uses defines its own subclass, so it sees
    only its own flags. This base has no members: it never changes.
    """


def keep_only[F: AllowLegitimateCharacters](
    kind: type[F], allow: Collection[AllowLegitimateCharacters]
) -> F:
    """The members of `allow` that belong to `kind`, combined."""
    return reduce(or_, (flag for flag in allow if isinstance(flag, kind)), kind(0))
