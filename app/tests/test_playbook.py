import os
import pytest
import yaml
import config
from detection.playbooks import load_playbook

@pytest.fixture
def playbook_sandbox(tmp_path, monkeypatch):
    """
    Factory fixture that provisions a virtual playground for playbooks.
    Patches config.PLAYBOOK_DIR so the application isolates execution to this temp folder.
    """
    # 1. Build sandboxed directory structure
    sandbox_dir = tmp_path / "data" / "playbooks"
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    
    # 2. Redirect configuration context to look here
    monkeypatch.setattr(config, "PLAYBOOK_DIR", str(sandbox_dir))
    
    def _write_file(filename: str, content: str):
        target_file = sandbox_dir / filename
        target_file.write_text(content, encoding="utf-8")
        return str(target_file)
        
    return _write_file


# --- Happy Paths & Fallback Layer Tests ---

def test_load_playbook_happy_path(playbook_sandbox):
    """Case 1: Verifies successful extraction of standard alert playbook instructions."""
    yaml_content = """
    name: "Brute Force Mitigation"
    alert_type: "multiple_failed_logins"
    instructions: |
      1. Check source IP in log query.
      2. Block via edge firewall.
    """
    playbook_sandbox("multiple_failed_logins.yaml", yaml_content)
    
    instructions = load_playbook("multiple_failed_logins")
    
    assert "1. Check source IP in log query." in instructions
    assert instructions.endswith("firewall.")


def test_load_playbook_fallback_to_global(playbook_sandbox):
    """Case 2: Verifies drop back to global_default when the specific playbook file is absent."""
    global_content = """
    name: "Global Incident Response Default"
    instructions: "Run standard diagnostic telemetry check."
    """
    playbook_sandbox("global_default.yaml", global_content)
    
    # Run an alert type that has no matching file in our sandbox
    instructions = load_playbook("unrecognized_wmi_activity")
    
    assert instructions == "Run standard diagnostic telemetry check."


def test_load_playbook_fallback_to_critical_static(playbook_sandbox):
    """Case 3: Verifies deployment of hardcoded emergency fallback when zero configuration files exist."""
    # Ensure our environment sandbox is entirely empty (No files written at all)
    instructions = load_playbook("any_alert_type")
    
    # Must cleanly match your absolute bare-minimum emergency string
    assert "1. Analyze the provided alert telemetry." in instructions
    assert "3. Provide a structured triage assessment" in instructions


# --- Resiliency and Security Testing ---

def test_load_playbook_corrupt_yaml_handling(playbook_sandbox):
    """Case 4: Verifies resilience against broken syntax or malformed type shapes."""
    # Scenario A: Broken syntax layout that will trigger yaml.YAMLError
    playbook_sandbox("broken_syntax.yaml", "name: [unclosed bracket string")
    
    # Scenario B: Valid YAML but parsed as a list instead of expected dict mapping
    playbook_sandbox("bad_shape.yaml", "- list_item_1\n- list_item_2")
    
    # Scenario C: Valid YAML dictionary shape, but instructions block is completely blank
    playbook_sandbox("missing_keys.yaml", "name: 'Empty Schema'\ninstructions: '   '")

    # Set up global default to verify the broken options pass right through it
    playbook_sandbox("global_default.yaml", "name: 'Global'\ninstructions: 'Fallback instructions text.'")

    assert load_playbook("broken_syntax") == "Fallback instructions text."
    assert load_playbook("bad_shape") == "Fallback instructions text."
    assert load_playbook("missing_keys") == "Fallback instructions text."


def test_load_playbook_path_traversal_sanitization(playbook_sandbox):
    """Case 5: Verifies that directory traversal query drops are successfully neutralized."""
    good_content = """
    name: "Sanitized Catch Block"
    instructions: "Path traversal successfully neutralized."
    """
    # Write file using its stripped flat name inside the playbooks directory
    playbook_sandbox("target_file.yaml", good_content)
    
    # Malicious lookup attempting to break out of the directory boundary
    malicious_input = "../../../../etc/target_file"
    instructions = load_playbook(malicious_input)
    
    assert instructions == "Path traversal successfully neutralized."