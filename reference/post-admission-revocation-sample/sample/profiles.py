"""Profile identifiers for stores, anchors, and exported evidence.

A store and its evidence are read with the rules of the profile they were created
under. A receiver configuration for another profile is refused with a reason; it is
never converted or reinterpreted.
"""
from __future__ import annotations

from contract import PROFILE as LEGACY_PROFILE

MIGRATION_PROFILE = "local-runtime-status-migration-demo-v1"
PROFILES = (LEGACY_PROFILE, MIGRATION_PROFILE)
# SQLite application_id values. A reader of one profile never opens the other's store.
APPLICATION_IDS = {LEGACY_PROFILE: 1447121989, MIGRATION_PROFILE: 1447121990}


class ProfileMismatch(ValueError):
    """The selected configuration and the store or evidence name different profiles."""
    def __init__(self, selected, found):
        self.selected, self.found = selected, found
        super().__init__("profile mismatch: selected " + str(selected) + ", found " + str(found))


def anchor_profile(anchor) -> str:
    """Legacy anchors have no profile member. Anything else must name a known profile."""
    if not isinstance(anchor, dict):
        raise ValueError("invalid anchor")
    if "profile" not in anchor:
        return LEGACY_PROFILE
    if anchor["profile"] != MIGRATION_PROFILE:
        raise ValueError("unknown anchor profile")
    return MIGRATION_PROFILE


def bundle_profile(bundle) -> str:
    if not isinstance(bundle, dict) or bundle.get("profile") not in PROFILES:
        raise ValueError("unknown evidence profile")
    return bundle["profile"]


def application_profile(application_id):
    for profile, value in APPLICATION_IDS.items():
        if value == application_id:
            return profile
    return None
