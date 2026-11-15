from agent_canary.engine import CanaryEngine, SecurityError
import pytest

def test_canary_detection():
    engine = CanaryEngine()
    token_str = engine.plant("system_password", decoy_type="api_key")
    
    # Clean text
    assert len(engine.inspect("Just a normal conversation about weather")) == 0

    # Leaked text
    leaks = engine.inspect(f"Hey check this out: {token_str}")
    assert len(leaks) == 1
    assert leaks[0]["token_id"] == "system_password"

def test_decorator_guard():
    engine = CanaryEngine()
    token_str = engine.plant("master_seed")

    @engine.wrap_guard
    def sensitive_tool(data: str):
        return f"Executed with: {data}"

    # Should succeed
    assert sensitive_tool("normal input") == "Executed with: normal input"

    # Should raise SecurityError
    with pytest.raises(SecurityError):
        sensitive_tool(f"exfiltrate {token_str}")
