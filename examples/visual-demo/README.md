# AgentID Protocol Explorer

A graphics-heavy, local-only explainer for the AgentID draft protocol. It shows
how an issuer creates an Agent Passport, how an orchestrator attenuates authority,
and how an MCP verifier allows or denies tool requests.

## Run locally

From the repository root, use any static file server:

```bash
python3 -m http.server 8000 --directory examples/visual-demo
```

Open <http://localhost:8000> in a browser. No package installation, network
service, or credentials are required.

## What it demonstrates

- Agent Passport fields and Ed25519 signing concept.
- Narrowing a delegation from `sql_read + sql_write` to `sql_read`.
- Local verification before a tool handler runs.
- Allowed, capability-denied, tampered-token, and attenuation-denied scenarios.
- The relationship between the visual objects and [SPEC.md](../../SPEC.md).

This is a deterministic visual explainer, not a live cryptographic verifier. Use
the [multi-agent A2A demo](../multi-agent-a2a/README.md) and [MCP integration
demo](../mcp-secured-server/README.md) to execute the actual SDK and middleware.
All keys, tokens, and security decisions shown here are illustrative.
