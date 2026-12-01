"""
main.py — Entry point. Starts the Flask + SocketIO server.

Usage:
  python main.py              # uses defaults from .env
  python main.py --port 5001  # run on different web port
"""

import eventlet
eventlet.monkey_patch()   # must be first — patches stdlib for async IO

import click
from config import Config


@click.command()
@click.option("--port", default=None, type=int, help="Web server port (overrides .env WEB_PORT)")
@click.option("--debug", is_flag=True, default=False, help="Enable Flask debug mode")
def main(port: int | None, debug: bool):
    """SecureChat — Encrypted P2P Messenger"""
    from src.web.app import app, socketio

    web_port = port or Config.WEB_PORT
    print(f"\n  🔐 SecureChat starting on http://localhost:{web_port}")
    print(f"  Google OAuth: {'enabled' if Config.GOOGLE_AUTH_ENABLED else 'disabled (manual username mode)'}\n")

    socketio.run(app, host="0.0.0.0", port=web_port, debug=debug, use_reloader=False)


if __name__ == "__main__":
    main()
