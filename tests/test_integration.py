"""Integration tests for P2P connection, handshake, text, and image exchange."""

import socket
import threading
import time
import pytest
from src.network.peer import Peer
from src.messenger.audit import AuditLog

@pytest.fixture
def peers(tmp_path):
    audit_a = AuditLog(str(tmp_path / "audit_a.jsonl"))
    audit_b = AuditLog(str(tmp_path / "audit_b.jsonl"))

    msgs_a = []
    msgs_b = []
    imgs_a = []
    imgs_b = []

    def emit_a(event, data):
        if event == "message":
            msgs_a.append(data)
        elif event == "image":
            imgs_a.append(data)

    def emit_b(event, data):
        if event == "message":
            msgs_b.append(data)
        elif event == "image":
            imgs_b.append(data)

    upload_a = tmp_path / "uploads_a"
    upload_b = tmp_path / "uploads_b"
    upload_a.mkdir()
    upload_b.mkdir()

    peer_a = Peer("alice", "alice@gmail.com", "http://avatar/a.png", str(upload_a), audit_a, emit_a)
    peer_b = Peer("bob", "bob@gmail.com", "http://avatar/b.png", str(upload_b), audit_b, emit_b)

    yield peer_a, peer_b, msgs_a, msgs_b, imgs_a, imgs_b, upload_b

    peer_a.disconnect()
    peer_b.disconnect()


def test_p2p_handshake_and_exchange(peers):
    peer_a, peer_b, msgs_a, msgs_b, imgs_a, imgs_b, upload_b = peers

    # Find free port
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    # Listen on Alice
    server_thread = threading.Thread(target=peer_a.listen, args=("127.0.0.1", port))
    server_thread.start()

    time.sleep(0.1)

    # Connect Bob
    client_thread = threading.Thread(target=peer_b.connect, args=("127.0.0.1", port))
    client_thread.start()

    server_thread.join(timeout=5)
    client_thread.join(timeout=5)

    assert peer_a.is_connected
    assert peer_b.is_connected
    assert peer_a.session_fingerprint == peer_b.session_fingerprint

    # Start recv loops
    peer_a.start_recv_loop()
    peer_b.start_recv_loop()

    # Send text: Alice -> Bob
    peer_a.send_text("Hello Bob from Alice!")
    time.sleep(0.3)

    assert len(msgs_b) == 1
    assert msgs_b[0]["text"] == "Hello Bob from Alice!"
    assert msgs_b[0]["sender"] == "alice"

    # Send image: Bob -> Alice
    fake_png = b"\x89PNG\r\n\x1a\nfakeimagebytes12345"
    peer_b.send_image(fake_png, "image/png", "test.png")
    time.sleep(0.3)

    assert len(imgs_a) == 1
    assert imgs_a[0]["sender"] == "bob"
    recv_filename = imgs_a[0]["filename"]
    # Check that decrypted image was saved
    recv_file_path = upload_b.parent / "uploads_a" / recv_filename
    assert recv_file_path.exists()
    assert recv_file_path.read_bytes() == fake_png

    # Check audit logs
    ok_a, _ = peer_a.audit.verify()
    ok_b, _ = peer_b.audit.verify()
    assert ok_a
    assert ok_b
