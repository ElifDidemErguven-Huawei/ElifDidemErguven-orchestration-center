# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Per-account Portal plugin preferences (#236).

The Portal shell lets a signed-in account switch plugins off. The list is kept
here, in the revisioned document store, so it follows the account across
browsers in file, PostgreSQL and MySQL mode alike, with no schema migration.

A list belongs to the session's account: its username, and in SQL mode also
its generation (``SessionIdentity.subject_id``), which a deleted and re-created
username does not share. A re-created account therefore starts without the
old account's list even if the old document was never removed. File mode has
a single account and no generation.

Documents are keyed by a digest of the username, so every username is a valid
key on every backend (no reserved file names, no case folding on Windows), and
an administrator deleting a user can remove that user's list by name.

These functions are synchronous: run them in a worker thread.
"""

import hashlib

from orchestrate.persistence.errors import StorageCorruptionError

NAMESPACE = "account_preferences"
MAX_DISABLED_PLUGINS = 256
MAX_PLUGIN_ID_LENGTH = 128


def _key(username: str) -> str:
    return hashlib.sha256(f"openan-account-preferences:{username}".encode("utf-8")).hexdigest()


def load_disabled_plugins(documents, identity) -> dict:
    """The account's disabled plugin IDs, and whether it ever saved a list.

    ``stored`` is False when the account has no saved list, including a list
    left behind by an earlier account with the same username.
    """
    record = documents.get(NAMESPACE, _key(identity.username))
    if (not isinstance(record, dict) or record.get("username") != identity.username
            or record.get("subject_id") != identity.subject_id):
        return {"disabled_plugins": [], "stored": False}
    plugin_ids = record.get("disabled_plugins")
    if not isinstance(plugin_ids, list) or not all(isinstance(item, str) for item in plugin_ids):
        raise StorageCorruptionError("Unreadable account preferences")
    return {"disabled_plugins": list(plugin_ids), "stored": True}


def save_disabled_plugins(documents, identity, plugin_ids) -> dict:
    """Replace the account's list; duplicates are dropped, order is kept."""
    unique = list(dict.fromkeys(plugin_ids))
    documents.save(NAMESPACE, _key(identity.username), {
        "username": identity.username,
        "subject_id": identity.subject_id,
        "disabled_plugins": unique,
    })
    return {"disabled_plugins": unique, "stored": True}


def delete_account_preferences(documents, username: str) -> bool:
    """Remove a user's list; False when there was none."""
    return documents.delete(NAMESPACE, _key(username))
