# Contributing

Thank you for contributing to AgentID.

## Before you open a pull request

- Keep changes small and focused.
- Update docs when behavior or public interfaces change.
- Add tests for new or fixed behavior when applicable.
- Follow existing style and naming conventions.

## Local validation

Use Python 3.9+ and Node.js 18+. Run these commands from the repository root. Install the Python packages together so the unpublished `agentid-core` dependency resolves locally; build the TypeScript core before testing middleware, which resolves `agentid-core` from the workspace. Commit both npm lockfiles when dependencies change.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e './sdks/python[dev]' -e './middleware/mcp-python[dev]' build
(cd sdks/python && python -m pytest tests)
(cd middleware/mcp-python && python -m pytest tests)
python examples/multi-agent-a2a/demo.py
python -m build sdks/python --outdir sdks/python/dist
python -m build middleware/mcp-python --outdir middleware/mcp-python/dist

(cd sdks/typescript && npm ci && npm test && npm run typecheck && npm run build && npm pack --dry-run)
(cd middleware/mcp-ts && npm ci && npm test && npm run typecheck && npm run build && npm pack --dry-run)
```

CI runs these checks on Python 3.9/3.12 and Node.js 18/22, plus the real MCP demo on Python 3.12. It checks package builds but does not publish anything. Publishing is a separate, manually approved workflow; see [RELEASING.md](RELEASING.md).

## Pull request guidance

- Describe the problem and the proposed change.
- Link to any relevant issue or discussion.
- Call out compatibility or security impact clearly.

## Security vulnerability reporting

Do **not** open a public issue for security vulnerabilities.

If you discover a security issue, report it privately to the maintainers with:

- a concise summary of the issue,
- affected components,
- steps to reproduce,
- impact assessment,
- any suggested mitigation.

If the repository later publishes a dedicated security contact or policy, follow that channel first.
