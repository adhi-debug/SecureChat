"""
protocol.py — Wire protocol: length-prefixed JSON frames over TCP.

Wire format:
  [ length (4 bytes, big-endian uint32) | JSON payload ]

Message types:
  handshake  — ECDH + signing key + user identity exchange
  message    — encrypted text chat message
  image      — encrypted image bytes (hex-encoded)
  ping       — keepalive
  bye        — graceful disconnect
"""

import json
import struct
import time
from enum import Enum


class MsgType(str, Enum):
    HANDSHAKE = "handshake"
    MESSAGE   = "message"
    IMAGE     = "image"
    PING      = "ping"
    BYE       = "bye"


MAX_FRAME_BYTES = 20 * 1024 * 1024   # 20 MB hard limit


# ------------------------------------------------------------------ #
# Low-level framing
# ------------------------------------------------------------------ #

def encode_frame(payload: dict) -> bytes:
    raw    = json.dumps(payload).encode()
    header = struct.pack(">I", len(raw))
    return header + raw


def decode_frame(data: bytes) -> dict:
    return json.loads(data)


def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by peer.")
        buf += chunk
    return buf


def recv_frame(sock) -> dict:
    raw_len = recv_exact(sock, 4)
    length  = struct.unpack(">I", raw_len)[0]
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"Frame too large: {length:,} bytes")
    return decode_frame(recv_exact(sock, length))


def send_frame(sock, payload: dict) -> None:
    sock.sendall(encode_frame(payload))


# ------------------------------------------------------------------ #
# Frame builders
# ------------------------------------------------------------------ #

def build_handshake(
    dh_pub: bytes,
    sign_pub: bytes,
    dh_signature: bytes,
    username: str,
    email: str = "",
    avatar_url: str = "",
) -> dict:
    """
    Handshake frame carries crypto keys + verified user identity.
    dh_signature = Ed25519 sig over dh_pub  (binds identity to DH key).
    """
    return {
        "type":         MsgType.HANDSHAKE,
        "dh_pub":       dh_pub.hex(),
        "sign_pub":     sign_pub.hex(),
        "dh_signature": dh_signature.hex(),
        "sender":       username,
        "email":        email,
        "avatar_url":   avatar_url,
        "timestamp":    time.time(),
    }


def build_message(ciphertext: bytes, signature: bytes, username: str) -> dict:
    return {
        "type":      MsgType.MESSAGE,
        "data":      ciphertext.hex(),
        "signature": signature.hex(),
        "sender":    username,
        "timestamp": time.time(),
    }


def build_image(
    ciphertext: bytes,
    signature: bytes,
    username: str,
    mime_type: str,
    filename: str,
) -> dict:
    return {
        "type":      MsgType.IMAGE,
        "data":      ciphertext.hex(),
        "signature": signature.hex(),
        "sender":    username,
        "mime_type": mime_type,
        "filename":  filename,
        "timestamp": time.time(),
    }


def build_ping(username: str) -> dict:
    return {"type": MsgType.PING, "sender": username, "timestamp": time.time()}


def build_bye(username: str) -> dict:
    return {"type": MsgType.BYE, "sender": username, "timestamp": time.time()}
