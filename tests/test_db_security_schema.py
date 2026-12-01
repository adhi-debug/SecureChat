import sqlite3

from src.auth import db


def test_init_db_migrates_existing_messages_and_is_idempotent(tmp_path, monkeypatch):
    database_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(database_path)
    connection.execute("""
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            message_type TEXT NOT NULL,
            ciphertext TEXT NOT NULL,
            nonce TEXT NOT NULL,
            tag TEXT NOT NULL,
            signature TEXT NOT NULL,
            timestamp REAL NOT NULL,
            delivered INTEGER DEFAULT 0
        )
    """)
    connection.execute("""
        INSERT INTO messages
        (sender, recipient, message_type, ciphertext, nonce, tag, signature, timestamp, delivered)
        VALUES ('alice', 'bob', 'text', 'aa', 'bb', 'cc', '', 1, 1)
    """)
    connection.commit()
    connection.close()

    monkeypatch.setattr(db, "DB_PATH", str(database_path))
    db.init_db()
    db.init_db()

    connection = db.get_db()
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(messages)")}
    tables = {
        row["name"] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
    }
    message = connection.execute(
        "SELECT delivered, client_id FROM messages WHERE id = 1"
    ).fetchone()
    connection.close()

    assert {"client_id", "target_message_id"} <= columns
    assert {"blocked_users", "abuse_reports", "hidden_messages"} <= tables
    assert message["delivered"] == 0
    assert message["client_id"] == "legacy-1"
