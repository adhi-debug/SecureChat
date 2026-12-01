"""
session.py — Global in-process state shared between Flask routes and P2P peer.

Since Flask + SocketIO runs in a single process, this module-level singleton
acts as the shared state store. Reset between connections.
"""

from __future__ import annotations
from typing import Callable, Any


class MessengerSession:
    """Singleton holding runtime state for one messenger session."""

    def __init__(self):
        self.user: dict | None = None          # authenticated user: {username, email, avatar_url}
        self.peer_instance     = None          # src.network.peer.Peer object
        self.socketio_instance = None          # Flask-SocketIO instance
        self.peer_info: dict | None = None     # connected peer: {username, email, avatar_url, session_fingerprint}
        self.connected: bool = False
        self.message_history: list[dict] = []  # for reconnect replay (optional)

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    def reset_connection(self) -> None:
        """Tear down any active P2P connection."""
        if self.peer_instance is not None:
            try:
                self.peer_instance.disconnect()
            except Exception:
                pass
        self.peer_instance   = None
        self.peer_info       = None
        self.connected       = False
        self.message_history = []

    def emit(self, event: str, data: Any = None) -> None:
        """Safe SocketIO emit — no-op if SocketIO not yet initialised."""
        if self.socketio_instance is not None:
            self.socketio_instance.emit(event, data or {})


# Module-level singleton — import this everywhere
messenger_session = MessengerSession()
