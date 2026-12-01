"""
db.py — SQLite database for users, OTP verification, chat requests/friends, and messages.
"""

import sqlite3
import os
import hashlib
from datetime import datetime, timezone

DATA_DIR = os.getenv("DATA_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "securechat.db")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT,
            avatar_url TEXT NOT NULL,
            verified INTEGER DEFAULT 0,
            public_sign_key TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS otps (
            email TEXT PRIMARY KEY,
            otp TEXT NOT NULL,
            expires_at REAL NOT NULL,
            attempts INTEGER DEFAULT 0
        )
    """)
    # Chat friendship / request bridge
    # status: 'pending', 'accepted', 'declined'
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS chat_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            recipient TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(sender, recipient)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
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
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_users (
            blocker TEXT NOT NULL,
            blocked TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (blocker, blocked),
            CHECK (blocker != blocked)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS abuse_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reporter TEXT NOT NULL,
            reported TEXT NOT NULL,
            category TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            status TEXT NOT NULL DEFAULT 'new'
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS hidden_messages (
            username TEXT NOT NULL,
            message_id INTEGER NOT NULL,
            hidden_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (username, message_id)
        )
    """)
    message_columns = {
        row["name"] for row in cursor.execute("PRAGMA table_info(messages)").fetchall()
    }
    if "client_id" not in message_columns:
        cursor.execute("ALTER TABLE messages ADD COLUMN client_id TEXT")
    if "target_message_id" not in message_columns:
        cursor.execute("ALTER TABLE messages ADD COLUMN target_message_id INTEGER")
    cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_id ON messages(client_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_messages_target_id ON messages(target_message_id)")
    cursor.execute(
        "UPDATE messages SET delivered = 0, client_id = 'legacy-' || id WHERE client_id IS NULL"
    )
    conn.commit()
    conn.close()

def hash_password(password: str) -> str:
    salt = "secure_salt_2026"
    return hashlib.sha256((password + salt).encode()).hexdigest()
