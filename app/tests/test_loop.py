import pytest
import json
from unittest.mock import MagicMock, patch
from llm.client import client
from agent.loop import run_soc_agent

# --- Mocking Helper Factories ---

def make_mock_llm_response(output_text="", tool_calls=None):
    """Helper factory to build structured nested mock objects matching the LLM client schema."""
    mock_response = MagicMock()
    mock_response.output_text = output_text
    
    # Simulate the iterable output layer (can hold function calls or be empty)
    mock_response.output = tool_calls or []
    return mock_response

def make_mock_tool_call(call_id, name, arguments_dict):
    """Helper factory to build individual function call requests matching the agent loop expectations."""
    mock_call = MagicMock()
    mock_call.type = "function_call"
    mock_call.call_id = call_id
    mock_call.name = name
    mock_call.arguments = json.dumps(arguments_dict)
    return mock_call


# --- The Core Test Suite ---

@patch("agent.loop.enrich_alert")
@patch("agent.loop.load_playbook")
@patch("agent.loop.client.responses.create")
def test_run_soc_agent_direct_conviction(mock_llm, mock_playbook, mock_enrich):
    """Case 1: Direct Conviction (Zero-Tool Happy Path)"""
    # Setup: Mock metadata layers out of scope
    mock_playbook.return_value = "Step 1. Review triage parameters."
    
    # Configure LLM to immediately return a finalized text summary without tools
    mock_llm.return_value = make_mock_llm_response(output_text="Alert is BENIGN. Authorized backup run identified.")

    # Action
    result = run_soc_agent({"alert_id": "test-001", "source": "splunk", "alert_type": "backup", "severity": "low", "timestamp": "2026-06-18T09:00:00Z", "entity": {"user": "sys_admin", "host": "srv-1", "ip": "10.0.0.5"}})

    # Assertions
    assert result == "Alert is BENIGN. Authorized backup run identified."
    mock_llm.assert_called_once()  # Proves the loop exited immediately on turn 0


@patch("agent.loop.enrich_alert")
@patch("agent.loop.load_playbook")
@patch("agent.loop.execute_tool")
@patch("agent.loop.client.responses.create")
def test_run_soc_agent_multi_turn_tool_chain(mock_llm, mock_execute_tool, mock_playbook, mock_enrich):
    """Case 2: Multi-Turn Tool Chain Execution (The Investigative Path)"""
    mock_playbook.return_value = "Step 1. Run query."
    mock_execute_tool.return_value = {"status": "success", "found_records": 4}

    # Setup Side Effect: Turn 0 requests a tool; Turn 1 returns the final report
    tool_request = make_mock_tool_call(call_id="call_abc123", name="query_logs", arguments_dict={"query": "malicious_user"})
    
    turn_0_response = make_mock_llm_response(tool_calls=[tool_request])
    turn_1_response = make_mock_llm_response(output_text="Investigation complete. Mitigated malicious session.")
    
    mock_llm.side_effect = [turn_0_response, turn_1_response]

    # Action
    result = run_soc_agent({"alert_id": "test-002", "source": "splunk", "alert_type": "brute_force", "severity": "high", "timestamp": "2026-06-18T09:00:00Z", "entity": {"user": "attacker", "host": "wkstn-5", "ip": "1.1.1.1"}})

    # Assertions
    assert result == "Investigation complete. Mitigated malicious session."
    assert mock_llm.call_count == 2
    mock_execute_tool.assert_called_once_with("query_logs", {"query": "malicious_user"})


@patch("agent.loop.enrich_alert")
@patch("agent.loop.load_playbook")
@patch("agent.loop.execute_tool")
@patch("agent.loop.client.responses.create")
def test_run_soc_agent_graceful_tool_failure(mock_llm, mock_execute_tool, mock_playbook, mock_enrich):
    """Case 3: Graceful Tool Failure Resilience Guardrail"""
    mock_playbook.return_value = "Step 1. Run verification tool."
    
    # Force the core tool executor tool registry layer to drop a hard runtime crash
    mock_execute_tool.side_effect = RuntimeError("Database timeout during transaction lookup.")

    tool_request = make_mock_tool_call(call_id="call_err", name="query_logs", arguments_dict={"query": "test"})
    turn_0_response = make_mock_llm_response(tool_calls=[tool_request])
    turn_1_response = make_mock_llm_response(output_text="Fallback applied after tool failure alert generated.")
    
    mock_llm.side_effect = [turn_0_response, turn_1_response]

    # Action
    result = run_soc_agent({"alert_id": "test-003", "source": "splunk", "alert_type": "brute_force", "severity": "high", "timestamp": "2026-06-18T09:00:00Z", "entity": {"user": "user", "host": "host", "ip": "1.1.1.1"}})

    # Assertions: Loop survived the tool crash and allowed the LLM to process the error string contract
    assert result == "Fallback applied after tool failure alert generated."
    assert mock_llm.call_count == 2


@patch("agent.loop.enrich_alert")
@patch("agent.loop.load_playbook")
@patch("agent.loop.client.responses.create")
def test_run_soc_agent_infinite_loop_brake(mock_llm, mock_playbook, mock_enrich, monkeypatch):
    """Case 4: Infinite Loop Hard Intercept Ceiling Boundary"""
    mock_playbook.return_value = "Step 1. Keep spinning."
    
    # Force maximum loops configuration down to a tight value of 2 to keep test execution snappy
    monkeypatch.setattr("agent.loop.AGENT_MAX_ITERATIONS", 2)

    # Continually feed tool request loops back into the pipeline execution thread
    tool_request = make_mock_tool_call(call_id="call_infinite", name="query_logs", arguments_dict={"query": "loop"})
    loop_response = make_mock_llm_response(tool_calls=[tool_request])
    
    mock_llm.return_value = loop_response

    # Action
    result = run_soc_agent({"alert_id": "test-004", "source": "splunk", "alert_type": "looping", "severity": "medium", "timestamp": "2026-06-18T09:00:00Z", "entity": {"user": "bot", "host": "host", "ip": "1.1.1.1"}})

    # Assertions: The loop realized it hit maximum ceiling iterations and deployed the safeguard
    assert result == "Max iterations reached."
    assert mock_llm.call_count == 2


@patch("agent.loop.enrich_alert")
@patch("agent.loop.load_playbook")
@patch("agent.loop.client.responses.create")
def test_run_soc_agent_llm_api_failure_loud_raising(mock_llm, mock_playbook, mock_enrich):
    """Case 5: LLM API Failure Mid-Investigation Error Bubbling"""
    mock_playbook.return_value = "Step 1. Evaluate context."
    
    # Simulate a network dropping out entirely from the cloud API boundary midpoint
    mock_llm.side_effect = Exception("OpenAI API Connection Dropped. 503 Gateway Timeout.")

    # Action & Assertion: Verify that the pipeline re-raises the exact exception loud and clear
    with pytest.raises(Exception) as exc_info:
        run_soc_agent({"alert_id": "test-005", "source": "splunk", "alert_type": "critical", "severity": "high", "timestamp": "2026-06-18T09:00:00Z", "entity": {"user": "admin", "host": "controller", "ip": "10.0.0.1"}})

    # Confirm the underlying metadata exception matches our tracked error inject payload
    assert "OpenAI API Connection Dropped" in str(exc_info.value)