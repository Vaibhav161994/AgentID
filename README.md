# AgentID 🛡️
**Vendor-neutral cryptographic identity, attestation, and delegation for AI agents (MCP & A2A).**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

## The Problem
As multi-agent systems and tools built on Anthropic's **Model Context Protocol (MCP)** scale, traditional cloud IAM (AWS IAM, Azure Entra) breaks down. Static API keys leak, and multi-hop agent delegation has zero cryptographic boundaries. If a sub-agent is prompt-injected, it can execute destructive tool calls.

## The Solution
**AgentID** provides lightweight, decentralized workload identity inspired by SPIFFE and Macaroon-style capability attenuation:
- **Agent Passports (`X-Agent-Passport`):** Cryptographically signed Ed25519 JWTs issued locally at startup. No cloud dependencies.
- **Delegation Chains (`X-Delegation-Chain`):** Multi-hop capability tokens that mathematically narrow permissions as tasks pass from user ➡️ orchestrator ➡️ sub-agent.
- **Local MCP Middleware:** Verify agent identity and enforce tool-level guardrails locally in under 2ms.

## Quickstart (Python)
```bash
pip install agentid-mcp
