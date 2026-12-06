# Changelog

All notable changes to AgentID are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the protocol is pre-1.0, the wire format may change between minor versions.
Breaking changes are called out explicitly.

## [Unreleased]

### Added

- Interactive visual explainer for the passport, delegation, and local
  verification flow (`examples/visual-demo/`).
- Conceptual ecosystem diagram (`docs/diagrams/agentid-ecosystem.svg`).
- Runnable Python quickstart (`examples/quickstart.py`) showing an allowed read
  and a denied write.
- Tag-triggered release workflow for PyPI and npm (`.github/workflows/release.yml`).
- `CHANGELOG.md`, `RELEASING.md`, launch drafts, and an external validation kit.
- Measured clean-environment time-to-first-verification (~5s on macOS with a
  warm package cache).

## [0.1.0-alpha.1] - 2026-12-06

First public alpha of the v0.1 draft protocol.

### Added

- `agentid-core` Python and TypeScript reference libraries: Agent Passport
  issuance and verification, delegation chains with capability attenuation, and
  caveat evaluation.
- `agentid-mcp` Python and TypeScript middleware: local passport verification and
  tool-level authorization before a handler runs.
- `SPEC.md` v0.1 wire protocol and cryptographic specification.
- `ARCHITECTURE.md`, `RUNTIME_CONSTRUCTS.md`, and `THREAT_MODEL.md`.
- A2A delegation attenuation demo and a real MCP stdio secured-server demo.
- CI covering Python 3.9/3.12, Node.js 18/22, and the MCP integration demo.

[Unreleased]: https://github.com/Vaibhav161994/AgentID/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: https://github.com/Vaibhav161994/AgentID/releases/tag/v0.1.0-alpha.1
