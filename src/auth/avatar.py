"""
avatar.py — Generates deterministic, aesthetic minimalist iOS/DiceBear/Robohash SVG avatars.
"""

import hashlib
import urllib.parse

def generate_avatar_url(seed: str) -> str:
    """
    Returns a high quality, deterministic avatar URL based on the username/email.
    Uses DiceBear's modern bottts or adventurer neutral SVG styles.
    """
    encoded_seed = urllib.parse.quote(seed.strip().lower())
    # DiceBear thumbs or bottts collection
    return f"https://api.dicebear.com/7.x/identicon/svg?seed={encoded_seed}&backgroundColor=007aff,5856d6,ff2d55,af52de,34c759"
