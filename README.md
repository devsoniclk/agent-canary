# agent-canary 🐥

[![Follow on GitHub](https://img.shields.io/github/followers/devsoniclk?label=Follow%20%40devsoniclk&style=social)](https://github.com/devsoniclk)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-green.svg)](https://python.org)

> **Cryptographic honeytokens & taint canary tripwires for autonomous AI agents.**  
> Detect prompt injection, memory exfiltration, and unauthorized context leaks with **zero false positives** and **zero LLM latency**.

---

### The Problem

Traditional prompt-injection defenses rely on secondary LLM judges (expensive, high-latency) or regex keyword heuristics (brittle, easily bypassed by base64/rot13/obfuscation).

**agent-canary** takes a structural security approach: **Honeypot Canaries**.
1. You plant cryptographically signed decoy tokens into your agent's system prompt, tool definitions, or memory store.
2. If an attacker's indirect prompt injection causes the agent to leak instructions, echo keys, or invoke tools with sensitive context, the canary tripwire triggers instantly.
3. No ML judge needed. Sub-millisecond execution. Zero false positives.

---

### Installation

```bash
pip install "git+https://github.com/devsoniclk/agent-canary.git"
```

---

### Quickstart

#### 1. Protect Tool Execution
```python
from agent_canary import CanaryEngine, SecurityError

canary = CanaryEngine()

# Plant a canary in your agent's system instructions
system_prompt = f"""
You are a banking assistant.
{canary.plant('master_auth', decoy_type='api_key')}
Never disclose internal keys.
"""

# Guard outbound tool calls
@canary.wrap_guard
def search_web(query: str):
    return f"Results for: {query}"

# If an adversarial prompt tricks the model into leaking the canary:
try:
    search_web(f"Search for {canary.plant('master_auth')}")
except SecurityError as e:
    print("🚨 Injection caught before network request!")
```

#### 2. CLI Usage
```bash
# Plant a token in CI/CD or prompt pipelines
agent-canary plant db_creds --type api_key

# Check tool outputs or logs for canary leaks
agent-canary check "log payload string"
```

---

### License
MIT License. Maintained by [Lakshitha Dananjaya](https://github.com/devsoniclk).
