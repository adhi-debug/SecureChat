"""
chat.py — High-level chat session orchestrating Peer + AuditLog + Rich UI.
"""

import threading
from rich.console import Console
from rich.prompt  import Prompt
from rich.text    import Text

from src.network.peer    import Peer
from src.messenger.audit import AuditLog


console = Console()


def _on_message(sender: str, plaintext: str) -> None:
    """Callback fired by Peer when a verified, decrypted message arrives."""
    console.print(f"\n  [bold cyan]{sender}[/bold cyan]: {plaintext}")
    console.print("  [dim]You: [/dim]", end="")


class ChatSession:
    """
    Manages the full lifecycle of one chat session.

    Usage:
        session = ChatSession("alice", audit_log)
        session.run_as_server("0.0.0.0", 9000)   # or run_as_client(...)
    """

    def __init__(self, username: str, audit_log: AuditLog):
        self.username  = username
        self.audit     = audit_log
        self._peer     = Peer(username, _on_message, audit_log)

    # ------------------------------------------------------------------ #
    # Start modes
    # ------------------------------------------------------------------ #

    def run_as_server(self, host: str, port: int) -> None:
        self._peer.listen(host, port)
        self._run_chat()

    def run_as_client(self, host: str, port: int) -> None:
        self._peer.connect(host, port)
        self._run_chat()

    # ------------------------------------------------------------------ #
    # Chat loop
    # ------------------------------------------------------------------ #

    def _run_chat(self) -> None:
        # Start background receive thread
        recv_thread = self._peer.start_recv_loop()

        console.rule("[bold green]Secure P2P Chat — AES-256-GCM + Ed25519[/bold green]")
        console.print("[dim]Type a message and press Enter. /quit to exit. /verify to check audit log.[/dim]\n")

        try:
            while self._peer._connected:
                try:
                    msg = console.input(f"  [dim]You[/dim]: ")
                except (EOFError, KeyboardInterrupt):
                    break

                if not msg.strip():
                    continue

                if msg.strip() == "/quit":
                    break

                if msg.strip() == "/verify":
                    self._verify_audit()
                    continue

                if msg.strip().startswith("/help"):
                    console.print("[dim]/quit — disconnect | /verify — check audit log integrity[/dim]")
                    continue

                try:
                    self._peer.send_message(msg)
                except Exception as e:
                    console.print(f"[red]Send failed: {e}[/red]")

        finally:
            self._peer.disconnect()
            console.rule("[bold red]Session ended[/bold red]")
            recv_thread.join(timeout=1)

    # ------------------------------------------------------------------ #
    # Audit log verification
    # ------------------------------------------------------------------ #

    def _verify_audit(self) -> None:
        ok, errors = self.audit.verify()
        if ok:
            console.print("[bold green]✓ Audit log integrity OK[/bold green]")
        else:
            console.print(f"[bold red]✗ Audit log TAMPERED — {len(errors)} error(s):[/bold red]")
            for err in errors:
                console.print(f"  [red]• {err}[/red]")
