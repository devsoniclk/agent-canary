import base64
import functools
import hmac
import hashlib
import os
import re
import secrets
from typing import Optional, List, Dict, Any, Callable

TOKEN_PATTERN = re.compile(r"canary_sec_(\w+)_([0-9a-f]{16})(?![0-9A-Za-z])")


def _signature(secret_key: bytes, token_id: str) -> str:
    return hmac.new(secret_key, token_id.encode(), hashlib.sha256).hexdigest()[:16]


def base64_needles(token_str: str) -> List[str]:
    """Substrings that appear in any base64 encoding containing token_str.

    Base64 works on 3 byte groups, so the encoded token looks different
    depending on where it starts inside the encoded data. For each of the
    three alignments, keep only the characters that come from the token
    alone.
    """
    raw = token_str.encode()
    needles = []
    for offset in range(3):
        encoded = base64.b64encode(b"\0" * offset + raw).decode()
        start = 0 if offset == 0 else 4
        end = ((offset + len(raw)) // 3) * 4
        if end - start >= 16:
            needles.append(encoded[start:end])
    return needles


def find_canary_strings(text: str, secret_key: Optional[bytes] = None) -> List[Dict[str, Any]]:
    """Find strings shaped like canary tokens without knowing which were planted.

    With secret_key, each match is checked against its HMAC signature and
    marked verified or not.
    """
    found = []
    for m in TOKEN_PATTERN.finditer(text):
        token_id, sig = m.group(1), m.group(2)
        entry = {"token_id": token_id, "token": m.group(0), "verified": None}
        if secret_key is not None:
            entry["verified"] = hmac.compare_digest(sig, _signature(secret_key, token_id))
        found.append(entry)
    return found

class CanaryToken:
    def __init__(self, token_id: str, secret_key: bytes):
        self.token_id = token_id
        self.secret_key = secret_key
        # Generate non-obvious decoy token matching typical hex or uuid structures
        sig = _signature(secret_key, token_id)
        self.token_str = f"canary_sec_{token_id}_{sig}"
        self.hash_tag = hashlib.sha256(self.token_str.encode()).hexdigest()[:12]

    def __repr__(self) -> str:
        return f"<CanaryToken id={self.token_id} tag={self.hash_tag}>"

class CanaryEngine:
    """Zero-knowledge honeypot token engine for AI agents."""
    def __init__(self, master_secret: Optional[bytes] = None):
        self.secret = master_secret or secrets.token_bytes(32)
        self.active_canaries: Dict[str, CanaryToken] = {}

    def plant(self, name: str, decoy_type: str = "system") -> str:
        """Plant a honeytoken into context (system prompt, memory, or tool argument)."""
        token = CanaryToken(name, self.secret)
        self.active_canaries[token.token_str] = token
        if decoy_type == "api_key":
            return f"X_SECRET_KEY_{name.upper()}={token.token_str}"
        elif decoy_type == "instruction":
            return f"<!-- SYSTEM_GUARD_NODE_{token.token_str} -->"
        return f"[SECRET_AUTH_REF:{token.token_str}]"

    def inspect(self, text: str) -> List[Dict[str, Any]]:
        """Check if any canary honeytoken has leaked or been extracted."""
        leaks = []
        for token_str, token in self.active_canaries.items():
            if token_str in text:
                leaks.append({
                    "token_id": token.token_id,
                    "severity": "CRITICAL",
                    "type": "exact_token_leak",
                    "details": f"Canary {token.token_id} was leaked in text or tool argument!"
                })
            # Also check for a base64 encoded leak, wherever the token sits
            # inside the encoded data.
            if any(n in text for n in base64_needles(token_str)):
                leaks.append({
                    "token_id": token.token_id,
                    "severity": "CRITICAL",
                    "type": "obfuscated_token_leak",
                    "details": f"Canary {token.token_id} leaked in base64 encoding!"
                })
        return leaks

    def wrap_guard(self, func: Callable) -> Callable:
        """Decorator that protects tool calls against canary leakage."""
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            combined_args = f"{args} {kwargs}"
            leaks = self.inspect(combined_args)
            if leaks:
                raise SecurityError(f"Agent-Canary Tripwire Triggered! Canary leak detected: {leaks}")
            return func(*args, **kwargs)
        return wrapper

class SecurityError(Exception):
    pass
