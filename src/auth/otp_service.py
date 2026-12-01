"""
otp_service.py — 6-digit OTP generation, storage, and Gmail dispatch.
"""

import smtplib
import random
import time
import os
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from src.auth.db import get_db

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("SMTP_PASS", "")

def generate_otp() -> str:
    return f"{random.randint(100000, 999999)}"

def store_otp(email: str, otp: str, lifetime_sec: int = 600):
    conn = get_db()
    cursor = conn.cursor()
    expires_at = time.time() + lifetime_sec
    cursor.execute("""
        INSERT INTO otps (email, otp, expires_at, attempts)
        VALUES (?, ?, ?, 0)
        ON CONFLICT(email) DO UPDATE SET
            otp=excluded.otp,
            expires_at=excluded.expires_at,
            attempts=0
    """, (email, otp, expires_at))
    conn.commit()
    conn.close()

def verify_otp(email: str, user_otp: str) -> tuple[bool, str]:
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT otp, expires_at, attempts FROM otps WHERE email = ?", (email,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return False, "No OTP found or requested. Please request a new code."

    stored_otp, expires_at, attempts = row["otp"], row["expires_at"], row["attempts"]
    if time.time() > expires_at:
        cursor.execute("DELETE FROM otps WHERE email = ?", (email,))
        conn.commit()
        conn.close()
        return False, "OTP has expired. Please request a new one."

    if attempts >= 5:
        cursor.execute("DELETE FROM otps WHERE email = ?", (email,))
        conn.commit()
        conn.close()
        return False, "Too many failed attempts. Please request a new OTP."

    if user_otp.strip() == stored_otp:
        cursor.execute("DELETE FROM otps WHERE email = ?", (email,))
        cursor.execute("UPDATE users SET verified = 1 WHERE email = ?", (email,))
        conn.commit()
        conn.close()
        return True, "Verification successful."
    else:
        cursor.execute("UPDATE otps SET attempts = attempts + 1 WHERE email = ?", (email,))
        conn.commit()
        conn.close()
        return False, "Incorrect OTP. Please check and try again."

def send_otp_email(to_email: str, otp: str) -> bool:
    """
    Sends the 6-digit OTP to to_email via SMTP.
    Falls back gracefully to server console logging if SMTP credentials are not yet supplied.
    """
    store_otp(to_email, otp)
    print(f"\n=======================================================")
    print(f" [OTP DISPATCH] Destination: {to_email} | OTP: {otp}")
    print(f"=======================================================\n")

    if not SMTP_USER or not SMTP_PASS:
        # Development mode fallback: OTP logged to console and stored in DB
        return True

    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"Your SecureChat Verification Code: {otp}"
        msg["From"] = f"SecureChat Security <{SMTP_USER}>"
        msg["To"] = to_email

        html = f"""
        <html>
          <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f2f2f7; padding: 30px; margin: 0;">
            <div style="max-width: 480px; margin: 0 auto; background: #ffffff; border-radius: 18px; padding: 32px; box-shadow: 0 4px 16px rgba(0,0,0,0.06); text-align: center;">
              <div style="font-size: 40px; margin-bottom: 12px;">🔐</div>
              <h2 style="color: #000000; margin: 0 0 8px; font-weight: 700;">SecureChat Verification</h2>
              <p style="color: #8e8e93; font-size: 14px; margin: 0 0 24px;">Enter the verification code below to confirm your Gmail account and access end-to-end encrypted chats.</p>
              
              <div style="background: #f2f2f7; padding: 18px; border-radius: 14px; font-size: 32px; font-weight: 800; letter-spacing: 8px; color: #007aff; margin: 0 auto 24px; font-family: monospace;">
                {otp}
              </div>

              <p style="font-size: 12px; color: #aeaeb2; margin: 0;">This code will expire in 10 minutes. If you did not request this, please ignore this email.</p>
            </div>
          </body>
        </html>
        """
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        return True
    except Exception as e:
        print(f"[!] SMTP dispatch failed: {e}. (Console OTP is still valid for verification)")
        return False
