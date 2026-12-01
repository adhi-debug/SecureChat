"""
google_auth.py — Direct, clean Google OAuth 2.0 flow using standard requests.
Bypasses Flow/PKCE code_verifier bugs completely.
"""

import urllib.parse
import requests

AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
USERINFO_ENDPOINT = "https://www.googleapis.com/oauth2/v2/userinfo"

SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
]


def create_auth_url(client_id: str, client_secret: str, redirect_uri: str) -> tuple[str, str, str]:
    """
    Constructs the direct Google OAuth URL.
    """
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": " ".join(SCOPES),
        "access_type": "offline",
        "prompt": "select_account"
    }
    url = f"{AUTH_ENDPOINT}?{urllib.parse.urlencode(params)}"
    return url, "direct_oauth", ""


def exchange_code(
    client_id: str,
    client_secret: str,
    redirect_uri: str,
    code: str,
    state: str = "",
    code_verifier: str = ""
) -> dict:
    """
    Exchanges the authorization code for tokens directly via HTTP POST.
    No PKCE / code_verifier required.
    """
    data = {
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}

    token_resp = requests.post(TOKEN_ENDPOINT, data=data, headers=headers, timeout=10)
    token_json = token_resp.json()

    if "error" in token_json:
        raise ValueError(f"Google token error: {token_json.get('error_description', token_json['error'])}")

    access_token = token_json.get("access_token")
    if not access_token:
        raise ValueError("No access_token returned by Google.")

    # Fetch User Profile
    userinfo_resp = requests.get(
        USERINFO_ENDPOINT,
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=10
    )
    userinfo = userinfo_resp.json()

    return {
        "username": userinfo.get("name") or userinfo.get("email", "Google User").split("@")[0],
        "email": userinfo.get("email", ""),
        "avatar_url": userinfo.get("picture", "")
    }
