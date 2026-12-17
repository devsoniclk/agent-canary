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


def test_base64_leak_detected_at_any_offset():
    import base64

    engine = CanaryEngine()
    token = engine.plant("db").split(":", 1)[1].rstrip("]")
    for prefix in ("", "k", "ke", "key=", 'export DB_TOKEN="'):
        blob = base64.b64encode((prefix + token + "\n").encode()).decode()
        leaks = engine.inspect(f"payload={blob}")
        assert [l["type"] for l in leaks] == ["obfuscated_token_leak"], prefix


def test_guard_keeps_function_metadata():
    engine = CanaryEngine()

    @engine.wrap_guard
    def search_web(query: str):
        """Search the web."""
        return query

    assert search_web.__name__ == "search_web"
    assert search_web.__doc__ == "Search the web."


def test_find_canary_strings_verifies_signatures():
    from agent_canary.engine import find_canary_strings

    engine = CanaryEngine(master_secret=b"shared")
    planted = engine.plant("db_creds", decoy_type="api_key")
    found = find_canary_strings(f"log line {planted}", b"shared")
    assert [(f["token_id"], f["verified"]) for f in found] == [("db_creds", True)]
    assert find_canary_strings(f"log line {planted}", b"other")[0]["verified"] is False
    assert find_canary_strings("canary_sec_x_0123", b"shared") == []


def test_cli_check_detects_token_from_separate_plant(monkeypatch, capsys):
    from agent_canary.cli import main

    monkeypatch.setenv("AGENT_CANARY_SECRET", "shared")
    monkeypatch.setattr("sys.argv", ["agent-canary", "plant", "db_creds"])
    main()
    planted = capsys.readouterr().out.strip()

    monkeypatch.setattr("sys.argv", ["agent-canary", "check", f"leaked {planted}"])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
    assert "'verified': True" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["prod-db", "db.main", "my key", ""])
def test_cli_plant_rejects_names_check_cannot_find(monkeypatch, name):
    from agent_canary.cli import main

    monkeypatch.setattr("sys.argv", ["agent-canary", "plant", name])
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 2
