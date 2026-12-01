"""
peer.py — TCP P2P connection with full crypto handshake.

Changes from v1:
  - Accepts emit_callback(event, data) so the web layer gets real-time updates
  - Handshake now exchanges user identity (username, email, avatar_url)
  - Supports IMAGE message type (encrypted binary)
  - Retry logic for client mode
  - Clean disconnect handling
"""

from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from typing import Callable, Any

from src.crypto.dh         import DHSession
from src.crypto.aes        import AESCipher
from src.crypto.signatures import SigningKey
from src.network.protocol  import (
    MsgType, recv_frame, send_frame,
    build_handshake, build_message, build_image, build_ping, build_bye,
)
from src.messenger.audit import AuditLog


class SecurityError(Exception):
    pass


class Peer:
    """
    One P2P connection endpoint.

    Args:
        username:       Display name / Gmail name.
        email:          Gmail address (empty if no OAuth).
        avatar_url:     Google profile picture URL.
        upload_folder:  Where to save received images.
        audit_log:      AuditLog for event recording.
        emit_callback:  fn(event: str, data: dict) → called on incoming events.
    """

    RECV_TIMEOUT  = 120   # seconds
    CONNECT_RETRY = 12
    RETRY_DELAY   = 2     # seconds between connection attempts

    def __init__(
        self,
        username: str,
        email: str = "",
        avatar_url: str = "",
        upload_folder: str = "uploads",
        audit_log: AuditLog | None = None,
        emit_callback: Callable[[str, Any], None] | None = None,
    ):
        self.username      = username
        self.email         = email
        self.avatar_url    = avatar_url
        self.upload_folder = upload_folder
        self.audit         = audit_log or AuditLog()
        self.emit_callback = emit_callback

        # Crypto state
        self._signing_key   = SigningKey()
        self._cipher: AESCipher | None = None
        self._peer_sign_pub: bytes | None = None
        self.peer_info: dict | None = None      # set after handshake
        self.session_fingerprint: str = ""

        # Network
        self._sock:      socket.socket | None = None
        self._connected: bool = False
        self._send_lock  = threading.Lock()

    # ================================================================== #
    # Public API
    # ================================================================== #

    def listen(self, host: str, port: int) -> None:
        """Block until one peer connects, then perform handshake."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        self._emit("status", {"text": f"Listening on port {port}…", "type": "info"})

        conn, addr = srv.accept()
        srv.close()
        self._emit("status", {"text": f"Incoming connection from {addr[0]}", "type": "info"})

        self._sock = conn
        self._sock.settimeout(self.RECV_TIMEOUT)
        self._handshake()

    def connect(self, host: str, port: int) -> None:
        """Connect to a listening peer, retry on failure, then handshake."""
        for attempt in range(1, self.CONNECT_RETRY + 1):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                sock.connect((host, port))
                self._sock = sock
                self._sock.settimeout(self.RECV_TIMEOUT)
                self._emit("status", {"text": f"Connected to {host}:{port}", "type": "info"})
                self._handshake()
                return
            except (ConnectionRefusedError, OSError, TimeoutError):
                self._emit("status", {
                    "text": f"Attempt {attempt}/{self.CONNECT_RETRY} — retrying…",
                    "type": "info",
                })
                time.sleep(self.RETRY_DELAY)

        raise ConnectionRefusedError(f"Could not reach {host}:{port}")

    def send_text(self, text: str) -> None:
        """Encrypt, sign, and send a text message."""
        self._require_connected()
        pt  = text.encode()
        ct  = self._cipher.encrypt(pt, aad=self.username.encode())
        sig = self._signing_key.sign(ct)
        with self._send_lock:
            send_frame(self._sock, build_message(ct, sig, self.username))
        self.audit.log("SEND", self.username, f"text message ({len(pt)} bytes)")

    def send_image(self, image_bytes: bytes, mime_type: str, filename: str) -> None:
        """Encrypt, sign, and send an image."""
        self._require_connected()
        ct  = self._cipher.encrypt(image_bytes, aad=self.username.encode())
        sig = self._signing_key.sign(ct)
        with self._send_lock:
            send_frame(self._sock, build_image(ct, sig, self.username, mime_type, filename))
        self.audit.log("SEND_IMAGE", self.username, f"{filename} ({len(image_bytes):,} bytes)")

    def start_recv_loop(self) -> threading.Thread:
        t = threading.Thread(target=self._recv_loop, daemon=True, name="p2p-recv")
        t.start()
        return t

    def disconnect(self) -> None:
        if self._sock and self._connected:
            try:
                with self._send_lock:
                    send_frame(self._sock, build_bye(self.username))
            except Exception:
                pass
        self._connected = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        self._sock = None

    @property
    def is_connected(self) -> bool:
        return self._connected

    # ================================================================== #
    # Handshake
    # ================================================================== #

    def _handshake(self) -> None:
        dh = DHSession()
        dh_pub   = dh.public_key_bytes()
        sign_pub = self._signing_key.public_key_bytes()
        dh_sig   = self._signing_key.sign(dh_pub)

        # Send ours
        with self._send_lock:
            send_frame(self._sock, build_handshake(
                dh_pub, sign_pub, dh_sig,
                self.username, self.email, self.avatar_url,
            ))

        # Receive peer's
        frame = recv_frame(self._sock)
        if frame.get("type") != MsgType.HANDSHAKE:
            raise SecurityError(f"Expected handshake, got {frame.get('type')}")

        peer_dh_pub   = bytes.fromhex(frame["dh_pub"])
        peer_sign_pub = bytes.fromhex(frame["sign_pub"])
        peer_dh_sig   = bytes.fromhex(frame["dh_signature"])

        if not SigningKey.verify(peer_sign_pub, peer_dh_pub, peer_dh_sig):
            raise SecurityError("Handshake signature INVALID — MITM detected!")

        self._peer_sign_pub = peer_sign_pub

        # Derive session key
        session_key = dh.derive_session_key(peer_dh_pub)
        self._cipher = AESCipher(session_key)
        self._connected = True

        # Fingerprint = first 16 hex chars of session key (like Signal safety numbers)
        self.session_fingerprint = session_key.hex()[:16]

        self.peer_info = {
            "username":            frame.get("sender", "unknown"),
            "email":               frame.get("email", ""),
            "avatar_url":          frame.get("avatar_url", ""),
            "session_fingerprint": self.session_fingerprint,
        }

        self.audit.log("HANDSHAKE", self.username,
                       f"Session with {self.peer_info['username']} ({self.peer_info['email']}) | "
                       f"key={self.session_fingerprint}")

        self._emit("peer_connected", self.peer_info)

    # ================================================================== #
    # Receive loop
    # ================================================================== #

    def _recv_loop(self) -> None:
        while self._connected:
            try:
                frame = recv_frame(self._sock)
                self._dispatch(frame)
            except (ConnectionError, OSError):
                break
            except Exception as e:
                self.audit.log("ERROR", self.username, str(e))

        self._connected = False
        self._emit("peer_disconnected", {})

    def _dispatch(self, frame: dict) -> None:
        t = frame.get("type")
        if   t == MsgType.MESSAGE: self._handle_message(frame)
        elif t == MsgType.IMAGE:   self._handle_image(frame)
        elif t == MsgType.PING:
            with self._send_lock:
                send_frame(self._sock, build_ping(self.username))
        elif t == MsgType.BYE:
            self._connected = False

    def _handle_message(self, frame: dict) -> None:
        ct, sig, sender = self._unpack(frame)
        if not SigningKey.verify(self._peer_sign_pub, ct, sig):
            self.audit.log("TAMPER", sender, "text message signature invalid — dropped")
            return
        plaintext = self._cipher.decrypt(ct, aad=sender.encode()).decode("utf-8", errors="replace")
        self.audit.log("RECV", sender, f"text ({len(plaintext)} chars)")
        self._emit("message", {
            "sender":     sender,
            "text":       plaintext,
            "timestamp":  frame.get("timestamp", time.time()),
            "avatar_url": self.peer_info.get("avatar_url", "") if self.peer_info else "",
            "is_mine":    False,
        })

    def _handle_image(self, frame: dict) -> None:
        ct, sig, sender = self._unpack(frame)
        if not SigningKey.verify(self._peer_sign_pub, ct, sig):
            self.audit.log("TAMPER", sender, "image signature invalid — dropped")
            return
        image_bytes = self._cipher.decrypt(ct, aad=sender.encode())
        mime_type   = frame.get("mime_type", "image/jpeg")
        orig_name   = frame.get("filename", "image.jpg")
        ext         = orig_name.rsplit(".", 1)[-1] if "." in orig_name else "jpg"
        save_name   = f"recv_{uuid.uuid4().hex[:8]}.{ext}"
        save_path   = os.path.join(self.upload_folder, save_name)

        os.makedirs(self.upload_folder, exist_ok=True)
        with open(save_path, "wb") as f:
            f.write(image_bytes)

        self.audit.log("RECV_IMAGE", sender, f"{save_name} ({len(image_bytes):,} bytes)")
        self._emit("image", {
            "sender":     sender,
            "url":        f"/uploads/{save_name}",
            "filename":   save_name,
            "timestamp":  frame.get("timestamp", time.time()),
            "avatar_url": self.peer_info.get("avatar_url", "") if self.peer_info else "",
            "is_mine":    False,
        })

    # ================================================================== #
    # Helpers
    # ================================================================== #

    def _unpack(self, frame: dict) -> tuple[bytes, bytes, str]:
        return (
            bytes.fromhex(frame["data"]),
            bytes.fromhex(frame["signature"]),
            frame.get("sender", "unknown"),
        )

    def _require_connected(self) -> None:
        if not self._connected or self._cipher is None:
            raise RuntimeError("Not connected.")

    def _emit(self, event: str, data: Any) -> None:
        if self.emit_callback:
            try:
                self.emit_callback(event, data)
            except Exception:
                pass
