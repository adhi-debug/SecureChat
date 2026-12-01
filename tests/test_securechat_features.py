import importlib

import pytest

from src.auth import db
from src.web.rate_limit import SlidingWindowLimiter


@pytest.fixture
def securechat(tmp_path, monkeypatch):
    database_path = tmp_path / "securechat.db"
    monkeypatch.setattr(db, "DB_PATH", str(database_path))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    module = importlib.import_module("src.web.app")
    module.init_db()
    module.app.config.update(TESTING=True)
    module.rate_limiter = SlidingWindowLimiter()
    module.audit_log = module.AuditLog(str(tmp_path / "audit.jsonl"))

    connection = db.get_db()
    for username in ("alice", "bob"):
        connection.execute(
            """INSERT OR IGNORE INTO users
               (username, email, password_hash, avatar_url, verified)
               VALUES (?, ?, 'hash', '/avatar.png', 1)""",
            (username, f"{username}@example.com"),
        )
    connection.execute(
        "INSERT OR REPLACE INTO chat_requests (sender, recipient, status) VALUES ('alice', 'bob', 'accepted')"
    )
    connection.commit()
    connection.close()
    return module


def _client_for(module, username):
    client = module.app.test_client()
    with client.session_transaction() as user_session:
        user_session["user"] = {
            "username": username,
            "email": f"{username}@example.com",
            "avatar_url": "/avatar.png",
            "verified": True,
        }
    return client


def test_health_headers_blocks_and_metadata_only_reports(securechat):
    module = securechat
    alice = _client_for(module, "alice")

    health = alice.get("/healthz")
    assert health.status_code == 200
    assert health.json == {"status": "ok"}
    assert health.headers["X-Content-Type-Options"] == "nosniff"

    blocked = alice.post("/api/contact/block", json={"peer": "bob", "action": "block"})
    assert blocked.status_code == 200
    assert alice.post("/api/contact/report", json={"peer": "bob", "category": "threats"}).status_code == 200

    bob = _client_for(module, "bob")
    request_result = bob.post("/api/request/send", json={"recipient": "alice"})
    assert request_result.status_code == 403

    connection = db.get_db()
    report = connection.execute("SELECT reporter, reported, category FROM abuse_reports").fetchone()
    connection.close()
    assert tuple(report) == ("alice", "bob", "threats")

    connection = db.get_db()
    connection.execute("DELETE FROM blocked_users WHERE blocker = 'alice' AND blocked = 'bob'")
    connection.execute(
        "INSERT INTO chat_requests (sender, recipient, status) VALUES ('alice', 'bob', 'accepted')"
    )
    connection.commit()
    connection.close()
    assert not module._is_blocked("alice", "bob")
    assert module._has_accepted_chat("alice", "bob")
    assert alice.get("/profile").status_code == 200
    chat_response = alice.get("/chat/bob")
    assert chat_response.status_code == 200, chat_response.location
    assert b'id="export-chat-btn"' in chat_response.data
    assert b'id="clear-chat-btn"' in chat_response.data

    now = [0.0]
    module.rate_limiter = SlidingWindowLimiter(clock=lambda: now[0])
    for _ in range(60):
        now[0] += 0.21
        assert alice.get("/api/search?q=b").status_code == 200
    now[0] += 0.21
    limited = alice.get("/api/search?q=b")
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0


def test_clear_chat_hides_conversation_only_for_requesting_user(securechat):
    module = securechat
    alice = _client_for(module, "alice")
    connection = db.get_db()
    message_types = ("text", "image", "reaction")
    for index, message_type in enumerate(message_types):
        connection.execute(
            """INSERT INTO messages
               (sender, recipient, message_type, ciphertext, nonce, tag, signature, timestamp)
               VALUES ('alice', 'bob', ?, 'ciphertext', 'nonce', 'tag', '', ?)""",
            (message_type, index + 1),
        )
    connection.commit()
    connection.close()

    response = alice.post("/api/conversations/bob/clear")
    assert response.status_code == 200
    assert response.json == {"status": "cleared", "hidden": len(message_types)}

    connection = db.get_db()
    assert connection.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == len(message_types)
    assert connection.execute(
        "SELECT COUNT(*) FROM hidden_messages WHERE username = 'alice'"
    ).fetchone()[0] == len(message_types)
    assert connection.execute(
        "SELECT COUNT(*) FROM hidden_messages WHERE username = 'bob'"
    ).fetchone()[0] == 0
    connection.close()

    _, alice_friends = module.get_friends_and_requests("alice")
    assert alice_friends[0]["last_message"] == "Secure bridge established"
    bob = _client_for(module, "bob")
    assert b'data-ciphertext="ciphertext"' not in alice.get("/chat/bob").data
    assert b'data-ciphertext="ciphertext"' in bob.get("/chat/alice").data


def test_socket_message_ack_and_delete_for_each_scope(securechat):
    module = securechat
    alice_http = _client_for(module, "alice")
    bob_http = _client_for(module, "bob")
    alice = module.socketio.test_client(module.app, flask_test_client=alice_http)
    bob = module.socketio.test_client(module.app, flask_test_client=bob_http)
    assert alice.is_connected()
    assert bob.is_connected()

    tag = "b" * 32
    result = alice.emit(
        "send_encrypted_payload",
        {
            "recipient": "bob",
            "message_type": "text",
            "ciphertext": "a" * 32 + tag,
            "nonce": "c" * 24,
            "tag": tag,
            "client_id": "d" * 32,
            "signature": "",
        },
        callback=True,
    )
    assert result["ok"] is True
    message_id = result["id"]
    assert any(event["name"] == "receive_encrypted_payload" for event in bob.get_received())

    bob.emit("message_received_ack", {"id": message_id})
    assert any(event["name"] == "message_delivery_status" for event in alice.get_received())

    bob_hidden = bob_http.post(f"/api/messages/{message_id}/delete", json={"scope": "me"})
    assert bob_hidden.status_code == 200
    connection = db.get_db()
    assert connection.execute("SELECT COUNT(*) FROM messages WHERE id = ?", (message_id,)).fetchone()[0] == 1
    connection.close()

    deleted = alice_http.post(f"/api/messages/{message_id}/delete", json={"scope": "everyone"})
    assert deleted.status_code == 200
    connection = db.get_db()
    assert connection.execute("SELECT COUNT(*) FROM messages WHERE id = ?", (message_id,)).fetchone()[0] == 0
    assert connection.execute("SELECT COUNT(*) FROM hidden_messages WHERE message_id = ?", (message_id,)).fetchone()[0] == 0
    connection.close()

    alice.disconnect()
    bob.disconnect()
