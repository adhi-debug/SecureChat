"""
app.py — Full-featured SecureChat Web Application.
Features:
  - Account Creation & Gmail OTP Verification
  - Google OAuth Login
  - Friend / Chat Request Approval System (Accept / Decline Bridge)
  - Split-view iOS Messenger Dashboard with Left Friends Sidebar
  - Persistent ECDH Key Management & Historic Decryption
  - Real-time Encryption Inspector & Session Fingerprint Safety Numbers
  - Encrypted Image Uploads & Fullscreen Lightbox
"""

import os
import time
import uuid
import json
import re
import sqlite3
from datetime import datetime
from flask import (
    Flask, session, redirect, url_for, request,
    render_template, jsonify, send_from_directory, flash
)
from flask_socketio import SocketIO, join_room, leave_room

from config import Config
from src.auth.db import get_db, init_db, hash_password
from src.auth.otp_service import generate_otp, send_otp_email, verify_otp
from src.auth.avatar import generate_avatar_url
from src.auth.google_auth import create_auth_url, exchange_code
from src.crypto.dh import DHSession
from src.crypto.aes import AESCipher
from src.crypto.signatures import SigningKey
from src.messenger.audit import AuditLog
from src.web.rate_limit import SlidingWindowLimiter

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["SECRET_KEY"] = Config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_IMAGE_BYTES
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

socketio = SocketIO(
    app,
    async_mode="eventlet",
    max_http_buffer_size=Config.MAX_IMAGE_BYTES * 2 + 1024 * 1024,
)

DATA_DIR = os.getenv("DATA_DIR", "data")
os.makedirs(DATA_DIR, exist_ok=True)
audit_log = AuditLog(path=os.path.join(DATA_DIR, "audit.jsonl"))

# Ensure required folders & database exist
os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
init_db()

# Connected online sockets: user_sid[username] = sid
online_users: dict[str, str] = {}
user_sockets: dict[str, str] = {}  # sid -> username
rate_limiter = SlidingWindowLimiter()
REPORT_CATEGORIES = {"harassment", "threats", "spam", "other"}


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
    return response


def _http_rate_limit(scope: str, identity: str, limit: int, window: int, cooldown: float = 0):
    retry_after = rate_limiter.consume(
        f"http:{scope}:{identity}", limit, window, cooldown
    )
    if not retry_after:
        return None
    response = jsonify({"error": "Too many requests. Please wait before trying again."})
    response.status_code = 429
    response.headers["Retry-After"] = str(retry_after)
    return response


def _socket_rate_limit(username: str, event: str, limit: int, window: int, cooldown: float = 0) -> bool:
    retry_after = rate_limiter.consume(
        f"socket:{event}:{username}", limit, window, cooldown
    )
    if not retry_after:
        return True
    socketio.emit(
        "operation_throttled",
        {"event": event, "retry_after": retry_after, "message": "Please slow down and try again."},
        to=request.sid,
    )
    return False


def _is_blocked(first: str, second: str, cursor=None) -> bool:
    owns_cursor = cursor is None
    conn = get_db() if owns_cursor else None
    active_cursor = conn.cursor() if owns_cursor else cursor
    active_cursor.execute(
        "SELECT 1 FROM blocked_users WHERE (blocker = ? AND blocked = ?) OR (blocker = ? AND blocked = ?) LIMIT 1",
        (first, second, second, first),
    )
    blocked = active_cursor.fetchone() is not None
    if conn:
        conn.close()
    return blocked


def _has_accepted_chat(first: str, second: str, cursor=None) -> bool:
    owns_cursor = cursor is None
    conn = get_db() if owns_cursor else None
    active_cursor = conn.cursor() if owns_cursor else cursor
    active_cursor.execute(
        """SELECT 1 FROM chat_requests
           WHERE status = 'accepted'
             AND ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?))
           LIMIT 1""",
        (first, second, second, first),
    )
    accepted = active_cursor.fetchone() is not None
    if conn:
        conn.close()
    return accepted


def _may_chat(first: str, second: str, cursor=None) -> bool:
    return first != second and not _is_blocked(first, second, cursor) and _has_accepted_chat(first, second, cursor)


def disconnect_user_sockets(username: str) -> None:
    for sid, owner in list(user_sockets.items()):
        if owner == username:
            socketio.server.disconnect(sid, namespace="/")


@app.route("/healthz")
def health_check():
    conn = get_db()
    try:
        conn.execute("SELECT 1")
    except sqlite3.Error:
        app.logger.exception("Health check database query failed.")
        return jsonify({"status": "unhealthy"}), 503
    finally:
        conn.close()
    return jsonify({"status": "ok"}), 200


# ── Auth Helpers ──────────────────────────────────────────────────────────

def get_current_user():
    user = session.get("user")
    if not user:
        return None
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, email, avatar_url, verified FROM users WHERE username = ?", (user["username"],))
    row = cursor.fetchone()
    conn.close()
    if row:
        return dict(row)
    return None


# ── Routes: Auth & Registration ───────────────────────────────────────────

@app.route("/")
def index():
    user = get_current_user()
    if user:
        if not user.get("verified"):
            return redirect(url_for("verify_view"))
        return redirect(url_for("chat_portal"))
    return redirect(url_for("login_view"))


@app.route("/login", methods=["GET", "POST"])
def login_view():
    if request.method == "POST":
        limited = _http_rate_limit("login-ip", request.remote_addr or "unknown", 120, 600)
        if limited:
            return limited
        identifier = request.form.get("identifier", "").strip()
        if len(identifier) > 254:
            return render_template("login.html", error="Invalid username/email or password.", google_enabled=Config.GOOGLE_AUTH_ENABLED), 400
        limited = _http_rate_limit("login-account", identifier.lower(), 8, 900, 1)
        if limited:
            return limited
        password = request.form.get("password", "")

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ? OR email = ?", (identifier, identifier))
        user = cursor.fetchone()
        conn.close()

        if not user or user["password_hash"] != hash_password(password):
            return render_template("login.html", error="Invalid username/email or password.", google_enabled=Config.GOOGLE_AUTH_ENABLED)

        session["user"] = {
            "username": user["username"],
            "email": user["email"],
            "avatar_url": user["avatar_url"],
            "verified": bool(user["verified"])
        }

        if not user["verified"]:
            otp = generate_otp()
            send_otp_email(user["email"], otp)
            return redirect(url_for("verify_view"))

        return redirect(url_for("chat_portal"))

    return render_template("login.html", google_enabled=Config.GOOGLE_AUTH_ENABLED)


@app.route("/register", methods=["GET", "POST"])
def register_view():
    if request.method == "POST":
        limited = _http_rate_limit("register", request.remote_addr or "unknown", 20, 3600, 3)
        if limited:
            return limited
        username = request.form.get("username", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            return render_template("register.html", error="All fields are required.")
        if len(username) > 64 or len(email) > 254 or len(password) > 1024:
            return render_template("register.html", error="One or more fields are too long."), 400

        if not email.endswith("@gmail.com") and "@" not in email:
            return render_template("register.html", error="Please provide a valid Gmail address.")

        conn = get_db()
        cursor = conn.cursor()
        try:
            avatar = generate_avatar_url(username)
            pwd_hash = hash_password(password)
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, avatar_url, verified)
                VALUES (?, ?, ?, ?, 0)
            """, (username, email, pwd_hash, avatar))
            conn.commit()
        except Exception:
            conn.close()
            return render_template("register.html", error="Username or Email already registered.")
        conn.close()

        otp = generate_otp()
        send_otp_email(email, otp)

        session["user"] = {
            "username": username,
            "email": email,
            "avatar_url": avatar,
            "verified": False
        }
        return redirect(url_for("verify_view"))

    return render_template("register.html")


@app.route("/verify", methods=["GET", "POST"])
def verify_view():
    user = session.get("user")
    if not user:
        return redirect(url_for("login_view"))

    if request.method == "POST":
        limited = _http_rate_limit("verify", user["email"].lower(), 8, 900, 1)
        if limited:
            return limited
        otp = request.form.get("otp", "").strip()
        ok, msg = verify_otp(user["email"], otp)
        if ok:
            user["verified"] = True
            session["user"] = user
            audit_log.log("USER_VERIFIED", user["username"], f"Gmail OTP verified for {user['email']}")
            return redirect(url_for("chat_portal"))
        else:
            return render_template("verify.html", user=user, error=msg)

    return render_template("verify.html", user=user)


@app.route("/resend-otp")
def resend_otp():
    user = session.get("user")
    if not user:
        return redirect(url_for("login_view"))
    limited = _http_rate_limit("resend-otp", user["email"].lower(), 3, 3600, 10)
    if limited:
        return limited
    otp = generate_otp()
    send_otp_email(user["email"], otp)
    flash("A new OTP has been sent to your Gmail.")
    return redirect(url_for("verify_view"))


def _get_redirect_uri():
    host = request.headers.get("X-Forwarded-Host", request.host)
    if "ngrok-free.dev" in host or "trycloudflare.com" in host or request.is_secure:
        return f"https://{host}/auth/callback"
    return Config.GOOGLE_REDIRECT_URI


@app.route("/auth/google")
def google_auth():
    if not Config.GOOGLE_AUTH_ENABLED:
        return redirect(url_for("login_view"))
    limited = _http_rate_limit("google-auth", request.remote_addr or "unknown", 20, 300, 1)
    if limited:
        return limited
    redirect_uri = _get_redirect_uri()
    auth_url, state, code_verifier = create_auth_url(
        Config.GOOGLE_CLIENT_ID,
        Config.GOOGLE_CLIENT_SECRET,
        redirect_uri
    )
    session["oauth_redirect_uri"] = redirect_uri
    return redirect(auth_url)


@app.route("/auth/callback")
def google_callback():
    if not Config.GOOGLE_AUTH_ENABLED:
        return redirect(url_for("login_view"))
    limited = _http_rate_limit("google-callback", request.remote_addr or "unknown", 30, 300, 1)
    if limited:
        return limited
    try:
        code = request.args.get("code")
        if not code:
            err = request.args.get("error", "Access denied by Google")
            return render_template("login.html", error=f"Google login cancelled: {err}", google_enabled=Config.GOOGLE_AUTH_ENABLED)

        redirect_uri = session.get("oauth_redirect_uri") or _get_redirect_uri()
        user_info = exchange_code(
            client_id=Config.GOOGLE_CLIENT_ID,
            client_secret=Config.GOOGLE_CLIENT_SECRET,
            redirect_uri=redirect_uri,
            code=code
        )
        email = user_info["email"].lower()
        default_username = email.split("@")[0].replace(".", "_")

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
        row = cursor.fetchone()

        if row:
            username = row["username"]
            avatar = row["avatar_url"]
        else:
            username = default_username
            avatar = user_info.get("avatar_url") or generate_avatar_url(username)
            cursor.execute("""
                INSERT INTO users (username, email, avatar_url, verified)
                VALUES (?, ?, ?, 1)
            """, (username, email, avatar))
            conn.commit()
        conn.close()

        session["user"] = {
            "username": username,
            "email": email,
            "avatar_url": avatar,
            "verified": True
        }
        audit_log.log("GOOGLE_LOGIN", username, f"Verified Google Login: {email}")
        return redirect(url_for("chat_portal"))
    except Exception as e:
        return render_template("login.html", error=f"Google Authentication failed: {e}", google_enabled=Config.GOOGLE_AUTH_ENABLED)


@app.route("/logout")
def logout():
    current = session.get("user")
    if current:
        disconnect_user_sockets(current["username"])
    session.clear()
    return redirect(url_for("login_view"))


# ── Portal & Sidebar Data Helpers ─────────────────────────────────────────

def get_friends_and_requests(username: str):
    conn = get_db()
    cursor = conn.cursor()

    # Incoming pending requests
    cursor.execute("""
        SELECT cr.id, cr.sender, u.avatar_url, u.email
        FROM chat_requests cr
        JOIN users u ON cr.sender = u.username
        WHERE cr.recipient = ? AND cr.status = 'pending'
          AND NOT EXISTS (
              SELECT 1 FROM blocked_users b
              WHERE (b.blocker = cr.recipient AND b.blocked = cr.sender)
                 OR (b.blocker = cr.sender AND b.blocked = cr.recipient)
          )
    """, (username,))
    incoming_requests = [dict(r) for r in cursor.fetchall()]

    # Accepted friends (either sender or recipient)
    cursor.execute("""
        SELECT CASE WHEN sender = ? THEN recipient ELSE sender END AS friend_username
        FROM chat_requests
        WHERE (sender = ? OR recipient = ?) AND status = 'accepted'
          AND NOT EXISTS (
              SELECT 1 FROM blocked_users b
              WHERE (b.blocker = ? AND b.blocked = CASE WHEN sender = ? THEN recipient ELSE sender END)
                 OR (b.blocker = CASE WHEN sender = ? THEN recipient ELSE sender END AND b.blocked = ?)
          )
    """, (username, username, username, username, username, username, username))
    friend_rows = cursor.fetchall()

    friends = []
    for f in friend_rows:
        f_user = f["friend_username"]
        cursor.execute("SELECT username, email, avatar_url FROM users WHERE username = ?", (f_user,))
        u_info = cursor.fetchone()
        if u_info:
            item = dict(u_info)
            # Find last message
            cursor.execute("""
                SELECT ciphertext, message_type, timestamp FROM messages
                WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?))
                  AND id NOT IN (SELECT message_id FROM hidden_messages WHERE username = ?)
                  AND message_type != 'reaction'
                ORDER BY timestamp DESC LIMIT 1
            """, (username, f_user, f_user, username, username))
            last_msg = cursor.fetchone()
            if last_msg:
                item["last_message"] = "[Image]" if last_msg["message_type"] == "image" else "[Encrypted Message]"
                d = datetime.fromtimestamp(last_msg["timestamp"])
                item["last_time"] = d.strftime("%H:%M")
            else:
                item["last_message"] = "Secure bridge established"
                item["last_time"] = ""
            friends.append(item)

    conn.close()
    return incoming_requests, friends


@app.route("/portal")
def chat_portal():
    user = get_current_user()
    if not user:
        return redirect(url_for("login_view"))
    if not user.get("verified"):
        return redirect(url_for("verify_view"))

    incoming_requests, friends = get_friends_and_requests(user["username"])
    return render_template("portal.html", user=user, incoming_requests=incoming_requests, friends=friends)


# ── Chat Request API (Accept / Decline Bridge) ────────────────────────────

@app.route("/api/request/send", methods=["POST"])
def send_request_api():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    limited = _http_rate_limit("chat-request", user["username"], 12, 600, 1)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400
    recipient = str(data.get("recipient", "")).strip().lower()

    if not recipient or len(recipient) > 64 or recipient == user["username"]:
        return jsonify({"error": "Invalid recipient"}), 400

    conn = get_db()
    cursor = conn.cursor()
    if _is_blocked(user["username"], recipient, cursor):
        conn.close()
        return jsonify({"error": "Could not send request to that user."}), 403

    # Check recipient exists
    cursor.execute("SELECT username, avatar_url FROM users WHERE username = ?", (recipient,))
    rec_user = cursor.fetchone()
    if not rec_user:
        conn.close()
        return jsonify({"error": "User does not exist"}), 404

    # Check existing request
    cursor.execute("""
        SELECT status, sender, recipient FROM chat_requests
        WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)
    """, (user["username"], recipient, recipient, user["username"]))
    existing = cursor.fetchone()

    if existing:
        conn.close()
        if existing["status"] == "accepted":
            return jsonify({"status": "already_connected"})
        elif existing["status"] == "pending":
            return jsonify({"status": "pending", "message": "Request is already pending acceptance."})
        elif existing["status"] == "declined":
            # Reopen
            conn = get_db()
            cursor = conn.cursor()
            cursor.execute("UPDATE chat_requests SET status = 'pending', sender = ?, recipient = ? WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)",
                           (user["username"], recipient, user["username"], recipient, recipient, user["username"]))
            conn.commit()
            conn.close()
            return jsonify({"status": "sent", "message": f"Chat request sent to {recipient}!"})

    cursor.execute("""
        INSERT INTO chat_requests (sender, recipient, status)
        VALUES (?, ?, 'pending')
    """, (user["username"], recipient))
    conn.commit()
    conn.close()

    # Notify recipient via WebSocket if online
    socketio.emit("chat_request_received", {
        "sender": user["username"],
        "avatar_url": user["avatar_url"]
    }, to=recipient)

    return jsonify({"status": "sent", "message": f"Chat request sent to {recipient}!"})


@app.route("/api/request/respond", methods=["POST"])
def respond_request_api():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401

    limited = _http_rate_limit("chat-request-response", user["username"], 30, 600, 0.5)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400
    sender = str(data.get("sender", "")).strip().lower()
    action = str(data.get("action", "")).strip().lower()

    if len(sender) > 64 or action not in ["accepted", "declined"]:
        return jsonify({"error": "Invalid action"}), 400

    conn = get_db()
    cursor = conn.cursor()
    if _is_blocked(user["username"], sender, cursor):
        conn.close()
        return jsonify({"error": "This request is unavailable."}), 404
    cursor.execute("""
        UPDATE chat_requests
        SET status = ?
        WHERE sender = ? AND recipient = ?
    """, (action, sender, user["username"]))
    changed = cursor.rowcount
    conn.commit()
    conn.close()

    if not changed:
        return jsonify({"error": "Request not found."}), 404
    if action == "accepted":
        socketio.emit("chat_request_accepted", {"peer": user["username"]}, to=sender)

    return jsonify({"status": action})


@app.route("/api/contact/block", methods=["POST"])
def block_contact_api():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("contact-block", user["username"], 10, 600, 1)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400
    peer = str(data.get("peer", "")).strip().lower()
    action = str(data.get("action", "block")).strip().lower()
    if not peer or len(peer) > 64 or peer == user["username"] or action not in {"block", "unblock"}:
        return jsonify({"error": "Invalid contact action"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE username = ?", (peer,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"error": "Contact not found"}), 404
    if action == "block":
        cursor.execute(
            "INSERT OR IGNORE INTO blocked_users (blocker, blocked) VALUES (?, ?)",
            (user["username"], peer),
        )
        cursor.execute(
            """DELETE FROM chat_requests
               WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)""",
            (user["username"], peer, peer, user["username"]),
        )
        conn.commit()
        conn.close()
        socketio.emit("contact_blocked", {"peer": user["username"]}, to=peer)
        audit_log.log("CONTACT_BLOCKED", user["username"], f"Blocked contact {peer}")
    else:
        cursor.execute(
            "DELETE FROM blocked_users WHERE blocker = ? AND blocked = ?",
            (user["username"], peer),
        )
        conn.commit()
        conn.close()
        audit_log.log("CONTACT_UNBLOCKED", user["username"], f"Unblocked contact {peer}")
    return jsonify({"status": action})


@app.route("/api/contact/report", methods=["POST"])
def report_contact_api():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("contact-report", user["username"], 5, 3600, 10)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400
    peer = str(data.get("peer", "")).strip().lower()
    category = str(data.get("category", "")).strip().lower()
    if not peer or len(peer) > 64 or peer == user["username"] or category not in REPORT_CATEGORIES:
        return jsonify({"error": "Invalid report"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE username = ?", (peer,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"error": "Contact not found"}), 404
    cursor.execute(
        "INSERT INTO abuse_reports (reporter, reported, category) VALUES (?, ?, ?)",
        (user["username"], peer, category),
    )
    conn.commit()
    conn.close()
    audit_log.log("CONTACT_REPORTED", user["username"], f"Reported contact {peer} ({category})")
    return jsonify({"status": "received"})


@app.route("/api/messages/<int:message_id>/delete", methods=["POST"])
def delete_message_api(message_id):
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("message-delete", user["username"], 30, 300, 0.2)
    if limited:
        return limited
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400
    scope = str(data.get("scope", "")).strip().lower()
    if scope not in {"me", "everyone"}:
        return jsonify({"error": "Invalid delete scope"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, sender, recipient FROM messages WHERE id = ?",
        (message_id,),
    )
    message = cursor.fetchone()
    if not message or user["username"] not in {message["sender"], message["recipient"]}:
        conn.close()
        return jsonify({"error": "Message not found"}), 404
    if scope == "everyone" and user["username"] != message["sender"]:
        conn.close()
        return jsonify({"error": "Only the sender can delete a message for everyone."}), 403

    if scope == "me":
        cursor.execute(
            "INSERT OR IGNORE INTO hidden_messages (username, message_id) VALUES (?, ?)",
            (user["username"], message_id),
        )
        conn.commit()
        conn.close()
        return jsonify({"status": "deleted"})

    cursor.execute(
        "SELECT id FROM messages WHERE target_message_id = ?",
        (message_id,),
    )
    deleted_ids = [message_id, *[row["id"] for row in cursor.fetchall()]]
    placeholders = ",".join("?" for _ in deleted_ids)
    cursor.execute(f"DELETE FROM messages WHERE id IN ({placeholders})", deleted_ids)
    cursor.execute(f"DELETE FROM hidden_messages WHERE message_id IN ({placeholders})", deleted_ids)
    conn.commit()
    conn.close()
    deleted_event = {"ids": deleted_ids}
    socketio.emit("messages_deleted", deleted_event, to=message["sender"])
    socketio.emit("messages_deleted", deleted_event, to=message["recipient"])
    audit_log.log("MESSAGE_DELETED", user["username"], f"Deleted message {message_id} for everyone")
    return jsonify({"status": "deleted"})


@app.route("/api/conversations/<peer_username>/clear", methods=["POST"])
def clear_conversation_api(peer_username):
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("conversation-clear", user["username"], 5, 300, 1)
    if limited:
        return limited

    peer_username = peer_username.strip().lower()
    if not peer_username or len(peer_username) > 64 or peer_username == user["username"]:
        return jsonify({"error": "Invalid conversation"}), 400

    conn = get_db()
    cursor = conn.cursor()
    if not _may_chat(user["username"], peer_username, cursor):
        conn.close()
        return jsonify({"error": "Conversation not found"}), 404

    cursor.execute(
        """INSERT OR IGNORE INTO hidden_messages (username, message_id)
           SELECT ?, id FROM messages
           WHERE (sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)""",
        (user["username"], user["username"], peer_username, peer_username, user["username"]),
    )
    hidden_count = cursor.rowcount
    conn.commit()
    conn.close()
    return jsonify({"status": "cleared", "hidden": hidden_count})


# ── Search Route ──────────────────────────────────────────────────────────

@app.route("/api/search")
def search_users():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("search", user["username"], 60, 60, 0.2)
    if limited:
        return limited
    q = request.args.get("q", "").strip().lower()
    if not q or len(q) > 64:
        return jsonify([])

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT username, email, avatar_url, verified
        FROM users
        WHERE username LIKE ? AND username != ?
        LIMIT 10
    """, (f"%{q}%", user["username"]))
    rows = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return jsonify(rows)


# ── Active Chat Route with Historic Message Decryption ────────────────────

@app.route("/chat/<peer_username>")
def chat_with_peer(peer_username):
    user = get_current_user()
    if not user:
        return redirect(url_for("login_view"))
    if not user.get("verified"):
        return redirect(url_for("verify_view"))

    peer_username = peer_username.strip().lower()
    if peer_username == user["username"]:
        return redirect(url_for("chat_portal"))

    conn = get_db()
    cursor = conn.cursor()
    if _is_blocked(user["username"], peer_username, cursor):
        conn.close()
        flash("This conversation is unavailable.")
        return redirect(url_for("chat_portal"))
    cursor.execute("SELECT username, email, avatar_url, verified FROM users WHERE username = ?", (peer_username,))
    peer = cursor.fetchone()

    if not peer:
        conn.close()
        flash("This conversation is not connected.")
        return redirect(url_for("chat_portal"))

    # Verify connection status
    cursor.execute("""
        SELECT status FROM chat_requests
        WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?)) AND status = 'accepted'
    """, (user["username"], peer_username, peer_username, user["username"]))
    connection = cursor.fetchone()
    if not connection:
        conn.close()
        flash("This conversation is not connected.")
        return redirect(url_for("chat_portal"))

    # Load historical message records
    cursor.execute("""
        SELECT id, sender, recipient, message_type, ciphertext, nonce, tag, timestamp, delivered, client_id, target_message_id
        FROM messages
        WHERE ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?))
          AND id NOT IN (SELECT message_id FROM hidden_messages WHERE username = ?)
        ORDER BY timestamp ASC
    """, (user["username"], peer_username, peer_username, user["username"], user["username"]))
    history_rows = cursor.fetchall()
    conn.close()

    history = []
    for m in history_rows:
        item = dict(m)
        d = datetime.fromtimestamp(item["timestamp"])
        item["time_formatted"] = d.strftime("%H:%M")
        history.append(item)

    incoming_requests, friends = get_friends_and_requests(user["username"])

    return render_template(
        "chat.html",
        user=user,
        peer=dict(peer),
        active_peer=dict(peer),
        incoming_requests=incoming_requests,
        friends=friends,
        history=history,
        bridge_accepted=bool(connection)
    )


# ── Profile Management (Edit Username & Delete Account) ───────────────────

@app.route("/profile")
def profile_view():
    user = get_current_user()
    if not user:
        return redirect(url_for("login_view"))
    if not user.get("verified"):
        return redirect(url_for("verify_view"))
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT blocked FROM blocked_users WHERE blocker = ? ORDER BY blocked", (user["username"],))
    blocked_contacts = [row["blocked"] for row in cursor.fetchall()]
    conn.close()
    return render_template(
        "profile.html",
        user=user,
        blocked_contacts=blocked_contacts,
        error=session.pop("profile_error", None),
        success=session.pop("profile_success", None),
    )


@app.route("/profile/update", methods=["POST"])
def update_profile():
    user = get_current_user()
    if not user:
        return redirect(url_for("login_view"))
    limited = _http_rate_limit("profile-update", user["username"], 5, 3600, 5)
    if limited:
        return limited

    new_username = request.form.get("username", "").strip().lower()
    if not new_username or new_username == user["username"]:
        return redirect(url_for("profile_view"))
    if len(new_username) > 64 or not re.fullmatch(r"[a-zA-Z0-9_]+", new_username):
        session["profile_error"] = "Use 1–64 letters, numbers, or underscores."
        return redirect(url_for("profile_view"))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT id FROM users WHERE username = ? AND id != ?", (new_username, user["id"]))
        if cursor.fetchone():
            conn.close()
            session["profile_error"] = f"Username '{new_username}' is already taken. Try another."
            return redirect(url_for("profile_view"))

        new_avatar = generate_avatar_url(new_username)
        cursor.execute("UPDATE users SET username = ?, avatar_url = ? WHERE id = ?", (new_username, new_avatar, user["id"]))
        cursor.execute("UPDATE messages SET sender = ? WHERE sender = ?", (new_username, user["username"]))
        cursor.execute("UPDATE messages SET recipient = ? WHERE recipient = ?", (new_username, user["username"]))
        cursor.execute("UPDATE chat_requests SET sender = ? WHERE sender = ?", (new_username, user["username"]))
        cursor.execute("UPDATE chat_requests SET recipient = ? WHERE recipient = ?", (new_username, user["username"]))
        cursor.execute("UPDATE blocked_users SET blocker = ? WHERE blocker = ?", (new_username, user["username"]))
        cursor.execute("UPDATE blocked_users SET blocked = ? WHERE blocked = ?", (new_username, user["username"]))
        cursor.execute("UPDATE abuse_reports SET reporter = ? WHERE reporter = ?", (new_username, user["username"]))
        cursor.execute("UPDATE abuse_reports SET reported = ? WHERE reported = ?", (new_username, user["username"]))
        cursor.execute("UPDATE hidden_messages SET username = ? WHERE username = ?", (new_username, user["username"]))
        conn.commit()
    except Exception as e:
        conn.close()
        session["profile_error"] = f"Update failed: {e}"
        return redirect(url_for("profile_view"))

    conn.close()

    session["user"]["username"] = new_username
    session["user"]["avatar_url"] = new_avatar
    audit_log.log("USERNAME_CHANGED", user["username"], f"Changed handle to '{new_username}'")

    session["profile_success"] = "Username and avatar updated successfully!"
    return redirect(url_for("profile_view"))


@app.route("/profile/delete", methods=["POST"])
def delete_account():
    user = get_current_user()
    if not user:
        return redirect(url_for("login_view"))
    limited = _http_rate_limit("account-delete", user["username"], 3, 3600, 10)
    if limited:
        return limited

    username = user["username"]
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM users WHERE id = ?", (user["id"],))
        cursor.execute("DELETE FROM otps WHERE email = ?", (user["email"],))
        cursor.execute("DELETE FROM messages WHERE sender = ? OR recipient = ?", (username, username))
        cursor.execute("DELETE FROM chat_requests WHERE sender = ? OR recipient = ?", (username, username))
        cursor.execute("DELETE FROM blocked_users WHERE blocker = ? OR blocked = ?", (username, username))
        cursor.execute("DELETE FROM hidden_messages WHERE username = ?", (username,))
        cursor.execute("DELETE FROM hidden_messages WHERE message_id NOT IN (SELECT id FROM messages)")
        conn.commit()
    except Exception as e:
        conn.close()
        session["profile_error"] = f"Delete failed: {e}"
        return redirect(url_for("profile_view"))

    conn.close()

    audit_log.log("ACCOUNT_DELETED", username, "Account and associated messages purged")
    disconnect_user_sockets(username)
    session.clear()
    return redirect(url_for("login_view"))


# ── File Upload Route ─────────────────────────────────────────────────────

@app.route("/upload", methods=["POST"])
def upload_file():
    user = get_current_user()
    if not user:
        return jsonify({"error": "Unauthorized"}), 401
    limited = _http_rate_limit("upload", user["username"], 10, 600, 2)
    if limited:
        return limited

    if "image" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["image"]
    if not file or not file.filename:
        return jsonify({"error": "Empty file"}), 400

    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else "jpg"
    filename = f"media_{uuid.uuid4().hex[:10]}.{ext}"
    filepath = os.path.join(Config.UPLOAD_FOLDER, filename)
    file.save(filepath)

    audit_log.log("MEDIA_UPLOAD", user["username"], f"Uploaded: {filename}")
    return jsonify({"url": f"/uploads/{filename}", "filename": filename})


@app.route("/uploads/<path:filename>")
def serve_upload(filename):
    return send_from_directory(Config.UPLOAD_FOLDER, filename)


# ── WebSocket Real-Time Chat & Crypto Exchange ────────────────────────────

@socketio.on("connect")
def handle_connect():
    user = session.get("user")
    if not user or not user.get("verified"):
        return False
    username = user["username"]
    if rate_limiter.consume(f"socket:connect:{username}", 20, 60, 1):
        return False
    was_online = username in online_users
    online_users[username] = request.sid
    user_sockets[request.sid] = username
    join_room(username)
    if not was_online:
        socketio.emit("presence", {"user": username, "status": "online"})


@socketio.on("disconnect")
def handle_disconnect():
    username = user_sockets.pop(request.sid, None)
    if username and online_users.get(username) == request.sid:
        replacement = next(
            (sid for sid, owner in user_sockets.items() if owner == username),
            None,
        )
        if replacement:
            online_users[username] = replacement
        else:
            online_users.pop(username, None)
            socketio.emit("presence", {"user": username, "status": "offline"})


@socketio.on("signal_key_exchange")
def handle_key_exchange(data):
    """
    Relays Diffie-Hellman public key + parameters between peers.
    Carries: recipient, dh_pub, need_response
    """
    sender = user_sockets.get(request.sid)
    if not sender or not isinstance(data, dict):
        return
    recipient = str(data.get("recipient", "")).strip().lower()
    public_key = data.get("dh_pub")
    if not recipient or not isinstance(public_key, str) or not re.fullmatch(r"[0-9a-fA-F]{130}", public_key):
        return
    if not _socket_rate_limit(sender, "key-exchange", 12, 60, 0.5):
        return
    if not _may_chat(sender, recipient):
        socketio.emit("operation_error", {"message": "This conversation is unavailable."}, to=request.sid)
        return

    socketio.emit("signal_key_exchange", {
        "sender": sender,
        "dh_pub": public_key.lower(),
        "need_response": data.get("need_response", True)
    }, to=recipient)


@socketio.on("send_encrypted_payload")
def handle_encrypted_payload(data):
    """
    Relays and stores encrypted payload (Text or Image).
    Contains: recipient, ciphertext, nonce, tag, signature, message_type
    """
    sender = user_sockets.get(request.sid)
    if not sender:
        return {"ok": False, "error": "Authentication required."}
    if not isinstance(data, dict):
        return {"ok": False, "error": "Invalid message payload."}
    recipient = str(data.get("recipient", "")).strip().lower()
    message_type = data.get("message_type", "text")
    ciphertext = data.get("ciphertext")
    nonce = data.get("nonce")
    tag = data.get("tag")
    client_id = str(data.get("client_id", ""))
    target_message_id = data.get("target_message_id")
    if not _socket_rate_limit(sender, "message-send", 40, 60, 0.35):
        return {"ok": False, "error": "Sending too quickly. Please wait and try again."}
    if not _may_chat(sender, recipient):
        return {"ok": False, "error": "This conversation is unavailable."}
    if not isinstance(message_type, str) or message_type not in {"text", "image", "reaction"}:
        return {"ok": False, "error": "Unsupported message type."}
    if not re.fullmatch(r"[0-9a-fA-F]{32}", client_id):
        return {"ok": False, "error": "Invalid message identifier."}
    if (
        not isinstance(ciphertext, str)
        or not isinstance(nonce, str)
        or not isinstance(tag, str)
        or not re.fullmatch(r"[0-9a-fA-F]{24}", nonce)
        or not re.fullmatch(r"[0-9a-fA-F]{32}", tag)
        or not re.fullmatch(r"[0-9a-fA-F]+", ciphertext)
        or len(ciphertext) < 32
        or ciphertext[-32:].lower() != tag.lower()
    ):
        return {"ok": False, "error": "Invalid encrypted payload."}
    max_payload_bytes = Config.MAX_IMAGE_BYTES if message_type == "image" else 16 * 1024
    if len(ciphertext) > 2 * (max_payload_bytes + 16):
        return {"ok": False, "error": "Message payload is too large."}
    if message_type == "reaction":
        if type(target_message_id) is not int or target_message_id < 1:
            return {"ok": False, "error": "Invalid reaction target."}
    elif target_message_id is not None:
        return {"ok": False, "error": "Unexpected message relation."}

    conn = get_db()
    cursor = conn.cursor()
    if message_type == "reaction":
        cursor.execute(
            """SELECT 1 FROM messages WHERE id = ? AND message_type IN ('text', 'image')
               AND ((sender = ? AND recipient = ?) OR (sender = ? AND recipient = ?))""",
            (target_message_id, sender, recipient, recipient, sender),
        )
        if not cursor.fetchone():
            conn.close()
            return {"ok": False, "error": "Reaction target not found."}

    cursor.execute("SELECT id, delivered FROM messages WHERE client_id = ? AND sender = ?", (client_id, sender))
    duplicate = cursor.fetchone()
    if duplicate:
        conn.close()
        return {
            "ok": True,
            "id": duplicate["id"],
            "client_id": client_id,
            "delivered": bool(duplicate["delivered"]),
            "duplicate": True,
        }

    payload = {
        "sender": sender,
        "recipient": recipient,
        "message_type": message_type,
        "ciphertext": ciphertext,
        "nonce": nonce,
        "tag": tag,
        "signature": "",
        "timestamp": time.time(),
        "extra": {},
        "client_id": client_id,
        "target_message_id": target_message_id,
    }
    if message_type == "image" and isinstance(data.get("extra"), dict):
        extra = data["extra"]
        payload["extra"] = {
            "filename": str(extra.get("filename", "Encrypted image"))[:255],
            "mime_type": str(extra.get("mime_type", "image/*"))[:100],
        }

    # Record to DB
    cursor.execute("""
        INSERT INTO messages (
            sender, recipient, message_type, ciphertext, nonce, tag,
            signature, timestamp, delivered, client_id, target_message_id
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
    """, (
        sender, recipient, payload["message_type"], payload["ciphertext"],
        payload["nonce"], payload["tag"], payload["signature"], payload["timestamp"],
        client_id, target_message_id,
    ))
    payload["id"] = cursor.lastrowid
    conn.commit()
    conn.close()

    audit_log.log("ENCRYPTED_MSG", sender, f"Encrypted payload dispatched to {recipient}")

    # Emit to recipient room
    socketio.emit("receive_encrypted_payload", payload, to=recipient)
    return {"ok": True, "id": payload["id"], "client_id": client_id, "delivered": False}


@socketio.on("message_received_ack")
def handle_message_received_ack(data):
    recipient = user_sockets.get(request.sid)
    if not recipient or not isinstance(data, dict) or type(data.get("id")) is not int:
        return
    if not _socket_rate_limit(recipient, "message-ack", 120, 60, 0.05):
        return
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT sender, recipient, delivered FROM messages WHERE id = ?", (data["id"],))
    row = cursor.fetchone()
    if not row or row["recipient"] != recipient:
        conn.close()
        return
    if not row["delivered"]:
        cursor.execute("UPDATE messages SET delivered = 1 WHERE id = ?", (data["id"],))
        conn.commit()
        socketio.emit(
            "message_delivery_status",
            {"id": data["id"], "delivered": True},
            to=row["sender"],
        )
    conn.close()


@socketio.on("verify_audit_log")
def handle_verify_audit():
    username = user_sockets.get(request.sid)
    if not username or not _socket_rate_limit(username, "audit-verify", 5, 60, 2):
        return
    ok, errors = audit_log.verify()
    if ok:
        socketio.emit("audit_result", {"status": "ok", "message": "All cryptographic ledger hashes verified intact."}, to=request.sid)
    else:
        socketio.emit("audit_result", {"status": "tampered", "errors": errors}, to=request.sid)
