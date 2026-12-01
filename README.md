# SecureChat

SecureChat is a web-based encrypted messenger built with Python, Flask-SocketIO, and browser WebCrypto. It supports account verification, real-time chat, encrypted media sharing, and optional Google sign-in.

## Requirements

- Git
- Python 3.12+ for a local run, or Docker Desktop with Docker Compose
- An ngrok account and domain only if you want to expose the app through a public HTTPS URL
- Google OAuth credentials and/or SMTP credentials only for those optional features

## Get the project

```powershell
git clone https://github.com/adhi-debug/SecureChat.git
cd SecureChat
Copy-Item .env.example .env
```

Edit `.env` for the features you want to use. Generate a unique Flask secret and replace `SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Never commit `.env`; it contains private credentials. `.env.example` is a safe template.

## Run locally with Python

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Open [http://localhost:5000](http://localhost:5000). To use another port, set `WEB_PORT` in `.env` or run `python main.py --port 5001`.

Email OTP works without SMTP during development: the code is printed in the app terminal. To send OTPs by email, configure `SMTP_USER` and `SMTP_PASS` in `.env` (for Gmail, use an app password, not your account password). Google sign-in is optional; leave its client ID and secret blank to disable it.

## Run with Docker

Docker Compose reads `.env`, so create it from `.env.example` first. The template includes placeholder ngrok values; they are not real credentials.

To run only the app locally, without starting ngrok:

```powershell
docker compose up -d --build securechat
```

Open [http://localhost:5000](http://localhost:5000). Follow logs with `docker compose logs -f securechat`.

## Run with Docker and ngrok

1. Create an ngrok account and reserve or select a domain in the [ngrok dashboard](https://dashboard.ngrok.com/).
2. Copy your ngrok authtoken from the dashboard.
3. In `.env`, set `NGROK_AUTHTOKEN` and `NGROK_DOMAIN` to your own values. `NGROK_DOMAIN` should be the hostname only, without `https://`.
4. If using Google sign-in through ngrok, set `GOOGLE_REDIRECT_URI` to `https://YOUR_NGROK_DOMAIN/auth/callback` before starting. Configure the same URL in Google Cloud as described below.
5. Start both containers:

   ```powershell
   docker compose up -d --build
   ```

6. Open `https://YOUR_NGROK_DOMAIN`. Check the tunnel if needed with:

   ```powershell
   docker compose logs -f ngrok
   ```

On Windows, you can also double-click `start_tunnel.bat` after configuring `.env`.

The app's Docker port is bound to localhost; public traffic is routed through the ngrok container. The database is stored in the `chat-data` Docker volume and survives `docker compose down`. `docker compose down -v` removes that volume and its data.

## Optional: Google OAuth

1. In [Google Cloud Console](https://console.cloud.google.com/), create or select a project and configure the OAuth consent screen.
2. Create an OAuth client ID with application type **Web application**.
3. Add the exact callback URI for your setup to **Authorized redirect URIs**:
   - Local: `http://localhost:5000/auth/callback`
   - ngrok: `https://YOUR_NGROK_DOMAIN/auth/callback`
4. Put the client ID and client secret in `.env` as `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.
5. Set `GOOGLE_REDIRECT_URI` to the same callback URI, then restart the app.

Google may require you to add test users while the OAuth consent screen is in testing mode.

## Configuration reference

| Variable | Purpose |
|---|---|
| `SECRET_KEY` | Flask session signing key; set a unique random value |
| `WEB_PORT` | Local app port (default `5000`) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Enable Google sign-in when both are set |
| `GOOGLE_REDIRECT_URI` | OAuth callback URL for the URL you use to access the app |
| `GOOGLE_API_KEY` | Optional Google API key |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` | Optional email delivery for OTP codes |
| `NGROK_AUTHTOKEN`, `NGROK_DOMAIN` | Required to start the ngrok Compose service |
| `DATA_DIR` | App database and audit data directory (default `data`) |
| `UPLOAD_FOLDER`, `MAX_IMAGE_MB` | Upload storage directory and image size limit |
| `P2P_PORT` | P2P port setting |

## Tests

```powershell
python -m pytest -v
```

The tests cover cryptographic utilities, audit logging, database security, rate limiting, and chat/file-transfer behavior.

## Security notes

- Do not commit `.env`, real OAuth client secrets, SMTP credentials, or ngrok tokens.
- Use a unique `SECRET_KEY` before exposing an instance to the internet.
- Verify a contact's safety number over a separate trusted channel.
- Chat keys are stored in the user's browser. Deleting a local key may make older messages unreadable on that device.
- Rate limiting is in-memory and intended for a single app process; multi-worker deployments need shared rate-limit storage.
