import hmac
import hashlib
import os
import re
import secrets
from typing import Optional, List, Dict, Any, Callable

class CanaryToken:
    def __init__(self, token_id: str, secret_key: bytes):
        self.token_id = token_id
        self.secret_key = secret_key
        # Generate non-obvious decoy token matching typical hex or uuid structures
        sig = hmac.new(secret_key, token_id.encode(), hashlib.sha256).hexdigest()[:16]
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
            # Also check for base64 encoded leak
            import base64
            b64_token = base64.b64encode(token_str.encode()).decode()
            if b64_token in text:
                leaks.append({
                    "token_id": token.token_id,
                    "severity": "CRITICAL",
                    "type": "obfuscated_token_leak",
                    "details": f"Canary {token.token_id} leaked in base64 encoding!"
                })
        return leaks

    def wrap_guard(self, func: Callable) -> Callable:
        """Decorator that protects tool calls against canary leakage."""
        def wrapper(*args, **kwargs):
            combined_args = f"{args} {kwargs}"
            leaks = self.inspect(combined_args)
            if leaks:
                raise SecurityError(f"Agent-Canary Tripwire Triggered! Canary leak detected: {leaks}")
            return func(*args, **kwargs)
        return wrapper

class SecurityError(Exception):
    pass
