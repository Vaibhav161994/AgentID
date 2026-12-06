"""Tests for caveat evaluation and end-to-end request verification."""

from __future__ import annotations

import pytest

from agentid import (
    AgentIDError,
    Caveat,
    DelegationChain,
    ErrorCode,
    evaluate_caveats,
    verify_request,
)
from conftest import AUDIENCE


def test_tool_allowlist_blocks_disallowed_tool():
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats(
            [Caveat("tool_allowlist", ["sql_read"])],
            request={"tool": "sql_write"},
        )
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_tool_allowlist_permits_allowed_tool():
    evaluate_caveats([Caveat("tool_allowlist", ["sql_read"])], request={"tool": "sql_read"})


def test_max_calls_budget():
    with pytest.raises(AgentIDError):
        evaluate_caveats([Caveat("max_calls", 2)], request={"calls": 2})
    evaluate_caveats([Caveat("max_calls", 2)], request={"calls": 1})


def test_time_window():
    with pytest.raises(AgentIDError):
        evaluate_caveats(
            [Caveat("time_window", {"start": 100, "end": 200})], now=500
        )
    evaluate_caveats([Caveat("time_window", {"start": 100, "end": 200})], now=150)


def test_region_mismatch():
    with pytest.raises(AgentIDError):
        evaluate_caveats([Caveat("region", "us-east-1")], request={"region": "eu-west-1"})


@pytest.mark.parametrize("context", [None, {}, {"tool": None}, {"tool": ""}])
def test_tool_allowlist_requires_tool(context):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("tool_allowlist", ["sql_read"])], request=context)
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


@pytest.mark.parametrize("value", [None, "sql_read", ["sql_read", 4], {"sql_read": True}])
def test_tool_allowlist_rejects_malformed_values(value):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("tool_allowlist", value)], request={"tool": "sql_read"})
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


@pytest.mark.parametrize("context", [None, {}, {"region": None}, {"region": ""}])
def test_region_requires_context(context):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("region", "us-east-1")], request=context)
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


@pytest.mark.parametrize("value", [None, "", 1, ["us-east-1"]])
def test_region_rejects_malformed_values(value):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("region", value)], request={"region": "us-east-1"})
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_region_permits_match():
    evaluate_caveats([Caveat("region", "us-east-1")], request={"region": "us-east-1"})


@pytest.mark.parametrize("context", [None, {}, {"calls": None}, {"calls": "0"}, {"calls": -1}, {"calls": 0.5}, {"calls": True}])
def test_max_calls_requires_trusted_count(context):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("max_calls", 2)], request=context)
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


@pytest.mark.parametrize("value", [None, 0, -1, "2", 2.5, True])
def test_max_calls_rejects_malformed_limit(value):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("max_calls", value)], request={"calls": 0})
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_max_calls_permits_first_call():
    evaluate_caveats([Caveat("max_calls", 2)], request={"calls": 0})


@pytest.mark.parametrize("value", [None, {}, {"start": 100}, {"end": 200},
    {"start": 200, "end": 100}, {"start": "100", "end": 200},
    {"start": 100, "end": 200.5}, {"start": True, "end": 200},
    {"start": -1, "end": 200}, {"start": 100, "end": 200, "other": 1},
    [100, 200]])
def test_time_window_rejects_malformed_shape(value):
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("time_window", value)], now=150)
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_unknown_caveat_fails_closed_by_default():
    with pytest.raises(AgentIDError) as exc:
        evaluate_caveats([Caveat("mystery", 1)])
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED


def test_unknown_caveat_can_be_ignored():
    evaluate_caveats([Caveat("mystery", 1)], ignore_unknown=True)


def test_verify_request_happy_path(passport, keyring):
    result = verify_request(
        passport_token=passport.token,
        resolve_key=lambda iss: keyring[iss],
        audience=AUDIENCE,
        required_capability="tool:sql_read",
    )
    assert result.subject == "did:agentid:agent:orchestrator-01"
    assert result.has_capability("tool:sql_read")


def test_verify_request_denies_missing_capability(passport, keyring):
    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            audience=AUDIENCE,
            required_capability="tool:sql_write",
        )
    assert exc.value.code == ErrorCode.CAPABILITY_DENIED


@pytest.mark.parametrize("header", ["", "W10"])
def test_empty_chain_header_denied(passport, keyring, header):
    with pytest.raises(AgentIDError) as exc:
        verify_request(passport_token=passport.token, resolve_key=lambda iss: keyring[iss],
                       chain_header=header, required_capability="tool:sql_read")
    assert exc.value.code == ErrorCode.MALFORMED


def test_unknown_passport_and_hop_keys_denied(passport, orchestrator_key, keyring):
    with pytest.raises(AgentIDError) as exc:
        verify_request(passport_token=passport.token, resolve_key=lambda iss: None)
    assert exc.value.code == ErrorCode.BAD_SIGNATURE

    chain = DelegationChain.start(parent=passport, delegatee="did:agentid:agent:worker-01",
                                  capabilities=["tool:sql_read"], private_key=orchestrator_key)
    with pytest.raises(AgentIDError) as exc:
        verify_request(passport_token=passport.token,
                       resolve_key=lambda iss: keyring[iss] if iss == passport.iss else None,
                       chain_header=chain.to_header())
    assert exc.value.code == ErrorCode.BAD_SIGNATURE


def test_verify_request_with_chain_and_caveat(passport, orchestrator_key, keyring):
    chain = DelegationChain.start(
        parent=passport,
        delegatee="did:agentid:agent:orchestrator-01",
        capabilities=["tool:sql_read"],
        private_key=orchestrator_key,
        caveats=[Caveat("tool_allowlist", ["sql_read"])],
    )
    result = verify_request(
        passport_token=passport.token,
        resolve_key=lambda iss: keyring[iss],
        chain_header=chain.to_header(),
        audience=AUDIENCE,
        required_capability="tool:sql_read",
        request_context={"tool": "sql_read"},
    )
    assert result.capabilities == ["tool:sql_read"]

    with pytest.raises(AgentIDError) as exc:
        verify_request(
            passport_token=passport.token,
            resolve_key=lambda iss: keyring[iss],
            chain_header=chain.to_header(),
            audience=AUDIENCE,
            required_capability="tool:sql_read",
            request_context={"tool": "sql_write"},
        )
    assert exc.value.code == ErrorCode.CAVEAT_UNSATISFIED
