# Copyright (c) 2026 Huawei Technologies Co., Ltd.
# All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""GET/PUT /rest/v1/orchestrate/auth/plugins: per-account Portal plugin preferences (#236).

The contract is the Portal client's: ``{disabled_plugins, stored}``, where
``stored`` is False until the account saves a list. These tests run the real
auth middleware and session store against a file document store; the SQL
backends run the storage half in tests/test_document_storage.py.
"""

import hashlib
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import orchestrate.server.frontend_support_server as fss
from orchestrate.persistence.documents import FileDocuments
from orchestrate.persistence.errors import StorageCorruptionError, StorageUnavailableError
from orchestrate.server import account_preferences as prefs
from orchestrate.server import auth
from orchestrate.server.access_password import hash_access_password
from orchestrate.server.auth import SessionIdentity

PLUGINS = "/rest/v1/orchestrate/auth/plugins"


@pytest.fixture
def documents(tmp_path, monkeypatch):
    store = FileDocuments(tmp_path)
    monkeypatch.setattr(fss, "current_context", lambda: SimpleNamespace(documents=store, has_users=False))
    return store


@pytest.fixture
def sessions(monkeypatch):
    """Real middleware and in-memory session store; returns a client factory per account."""
    conf = {"persistence_mode": "file", "enable_https": "false",
            "access_password": hash_access_password("SyntheticBusiness9!")}
    monkeypatch.setattr(auth, "get_conf", lambda: conf)
    monkeypatch.setattr(auth, "current_context", lambda: SimpleNamespace(has_users=False))
    monkeypatch.setattr(auth, "_session_store", auth._SessionStore())
    monkeypatch.setattr(auth, "_pending_password_change", set())

    def client_for(username, role="user"):
        token, _ = auth.get_session_store().create(username, role)
        return TestClient(fss.app, headers={"Authorization": "Bearer " + token})

    return client_for


def data(response):
    return response.json()["data"]


# --- the endpoint contract ---------------------------------------------------------

def test_an_account_that_never_saved_gets_an_empty_unstored_list(sessions, documents):
    response = sessions("admin", "admin").get(PLUGINS)
    assert response.status_code == 200
    assert response.json()["code"] == 200
    assert data(response) == {"disabled_plugins": [], "stored": False}


def test_a_saved_list_is_returned_deduplicated_in_order(sessions, documents):
    client = sessions("admin", "admin")
    response = client.put(PLUGINS, json={"disabled_plugins": ["skill-center", "hello-portal", "skill-center"]})
    assert response.status_code == 200
    assert data(response) == {"disabled_plugins": ["skill-center", "hello-portal"], "stored": True}
    assert data(client.get(PLUGINS)) == {"disabled_plugins": ["skill-center", "hello-portal"], "stored": True}


def test_saving_an_empty_list_is_remembered_as_saved(sessions, documents):
    """An empty saved list must not look unsaved, or the Portal would re-import the browser's list."""
    client = sessions("admin", "admin")
    client.put(PLUGINS, json={"disabled_plugins": ["skill-center"]})
    client.put(PLUGINS, json={"disabled_plugins": []})
    assert data(client.get(PLUGINS)) == {"disabled_plugins": [], "stored": True}


def test_lists_belong_to_their_account_and_follow_it_to_new_sessions(sessions, documents):
    alice, bob = sessions("alice"), sessions("bob")
    alice.put(PLUGINS, json={"disabled_plugins": ["skill-center"]})
    assert data(bob.get(PLUGINS)) == {"disabled_plugins": [], "stored": False}
    bob.put(PLUGINS, json={"disabled_plugins": ["execution-center"]})
    # A second browser: a new session of the same account.
    assert data(sessions("alice").get(PLUGINS)) == {"disabled_plugins": ["skill-center"], "stored": True}
    assert data(sessions("bob").get(PLUGINS))["disabled_plugins"] == ["execution-center"]


@pytest.mark.parametrize("body, message", [
    ({}, "body.disabled_plugins: Field required"),
    ({"disabled_plugins": "skill-center"}, "valid list"),
    ({"disabled_plugins": [1]}, "valid string"),
    ({"disabled_plugins": [None]}, "valid string"),
    ({"disabled_plugins": [""]}, "at least 1 character"),
    ({"disabled_plugins": ["x" * 129]}, "at most 128 characters"),
    ({"disabled_plugins": ["skill\ncenter"]}, "should match pattern"),
    ({"disabled_plugins": ["p%d" % i for i in range(257)]}, "at most 256 items"),
])
def test_invalid_lists_are_rejected_and_nothing_is_stored(sessions, documents, body, message):
    client = sessions("admin", "admin")
    response = client.put(PLUGINS, json=body)
    assert response.status_code == 422
    assert message in response.json()["message"]
    assert data(client.get(PLUGINS))["stored"] is False


def test_the_limits_themselves_are_accepted(sessions, documents):
    client = sessions("admin", "admin")
    longest = ["x" * prefs.MAX_PLUGIN_ID_LENGTH]
    assert client.put(PLUGINS, json={"disabled_plugins": longest}).status_code == 200
    most = ["p%d" % i for i in range(prefs.MAX_DISABLED_PLUGINS)]
    assert data(client.put(PLUGINS, json={"disabled_plugins": most}))["disabled_plugins"] == most


@pytest.mark.parametrize("method", ["get", "put"])
def test_requests_without_a_session_are_rejected(sessions, documents, method):
    sessions("admin", "admin")  # auth is configured
    client = TestClient(fss.app)
    response = client.get(PLUGINS) if method == "get" else client.put(PLUGINS, json={"disabled_plugins": []})
    assert response.status_code == 401


def test_an_account_that_must_change_its_password_cannot_use_it_yet(sessions, documents):
    client = sessions("alice")
    auth.mark_must_change_password("alice")
    assert client.get(PLUGINS).status_code == 403
    assert client.put(PLUGINS, json={"disabled_plugins": []}).status_code == 403


def test_the_handler_checks_the_session_itself(sessions):
    """The auth middleware is not the only enforcement boundary."""
    request = SimpleNamespace(headers={}, cookies={})
    with pytest.raises(HTTPException) as exc:
        fss._session_account(request)
    assert exc.value.status_code == 401


def test_storage_failures_map_to_storage_status_codes(sessions, monkeypatch):
    class Unavailable:
        def get(self, *args):
            raise StorageUnavailableError("down")

        save = get

    monkeypatch.setattr(fss, "current_context", lambda: SimpleNamespace(documents=Unavailable(), has_users=False))
    client = sessions("admin", "admin")
    assert client.get(PLUGINS).status_code == 503
    assert client.put(PLUGINS, json={"disabled_plugins": []}).status_code == 503


# --- storage rules --------------------------------------------------------------------

def identity(username="alice", subject_id=None):
    return SessionIdentity(username, "user", subject_id=subject_id)


def test_a_recreated_account_does_not_inherit_the_old_list(tmp_path):
    """In SQL mode a deleted and re-created username gets a new generation."""
    documents = FileDocuments(tmp_path)
    prefs.save_disabled_plugins(documents, identity(subject_id="generation-1"), ["skill-center"])
    assert prefs.load_disabled_plugins(documents, identity(subject_id="generation-2")) == {
        "disabled_plugins": [], "stored": False}
    assert prefs.load_disabled_plugins(documents, identity(subject_id="generation-1"))["stored"] is True


@pytest.mark.parametrize("username", ["con", "NUL", "aux.txt", "../escape", "a/b", "Alice", "alice", "名字"])
def test_any_username_is_a_valid_key_and_case_is_kept_apart(tmp_path, username):
    """Keys are digests: no reserved names, path characters or case folding (Windows)."""
    documents = FileDocuments(tmp_path)
    prefs.save_disabled_plugins(documents, identity(username), [username])
    assert prefs.load_disabled_plugins(documents, identity(username)) == {
        "disabled_plugins": [username], "stored": True}
    other = "alice" if username == "Alice" else "Alice"
    assert prefs.load_disabled_plugins(documents, identity(other))["stored"] is False
    stored = [p.name for p in tmp_path.rglob("*.json") if "account_preferences" in p.parts]
    assert stored == [hashlib.sha256(f"openan-account-preferences:{username}".encode()).hexdigest() + ".json"]


@pytest.mark.parametrize("record", [
    {"username": "alice", "subject_id": None, "disabled_plugins": "skill-center"},
    {"username": "alice", "subject_id": None, "disabled_plugins": ["ok", 3]},
    {"username": "alice", "subject_id": None},
])
def test_an_unreadable_list_is_reported_not_replaced(tmp_path, sessions, monkeypatch, record):
    documents = FileDocuments(tmp_path)
    documents.save(prefs.NAMESPACE, prefs._key("alice"), record)
    with pytest.raises(StorageCorruptionError):
        prefs.load_disabled_plugins(documents, identity())
    monkeypatch.setattr(fss, "current_context", lambda: SimpleNamespace(documents=documents, has_users=False))
    response = sessions("alice").get(PLUGINS)
    assert response.status_code == 500
    assert response.json()["message"] == "Storage operation failed"


def test_a_document_written_for_another_username_is_not_returned(tmp_path):
    documents = FileDocuments(tmp_path)
    documents.save(prefs.NAMESPACE, prefs._key("alice"), {
        "username": "mallory", "subject_id": None, "disabled_plugins": ["x"]})
    assert prefs.load_disabled_plugins(documents, identity())["stored"] is False


# --- deleting a user ---------------------------------------------------------------

def test_deleting_a_user_removes_their_list_before_the_user(sessions, documents, monkeypatch):
    prefs.save_disabled_plugins(documents, identity("bob"), ["skill-center"])
    calls = []

    def delete_user(username):
        calls.append((username, documents.get(prefs.NAMESPACE, prefs._key(username))))
        return True

    monkeypatch.setattr("database.utils.user_store.delete_user", delete_user)
    response = sessions("admin", "admin").delete("/rest/v1/orchestrate/auth/users/bob")
    assert response.status_code == 200
    assert calls == [("bob", None)]   # the list was already gone when the user was deleted


def test_a_user_whose_list_cannot_be_removed_is_not_deleted(sessions, monkeypatch):
    class Unavailable:
        def delete(self, *args):
            raise StorageUnavailableError("down")

    monkeypatch.setattr(fss, "current_context", lambda: SimpleNamespace(documents=Unavailable(), has_users=False))
    deleted = []
    monkeypatch.setattr("database.utils.user_store.delete_user", lambda username: deleted.append(username) or True)
    response = sessions("admin", "admin").delete("/rest/v1/orchestrate/auth/users/bob")
    assert response.status_code == 503
    assert deleted == []


def test_deleting_an_unknown_user_is_still_404(sessions, documents, monkeypatch):
    monkeypatch.setattr("database.utils.user_store.delete_user", lambda username: False)
    response = sessions("admin", "admin").delete("/rest/v1/orchestrate/auth/users/ghost")
    assert response.status_code == 404
