# Multi-Agent A2A Demo

Demonstrates **capability attenuation** across a delegation chain:

```
user ──▶ orchestrator ──▶ sub-agent
         (sql_read,       (sql_read only,
          sql_write,       tool_allowlist caveat)
          http_get)
```

## Run

```bash
cd sdks/python && pip install -e .
python examples/multi-agent-a2a/demo.py
```

## What it shows

1. A user issues a root passport to an orchestrator with broad capabilities.
2. The orchestrator delegates a **narrower** grant to a sub-agent.
3. A verifier **allows** an in-scope call (`sql_read`).
4. A verifier **denies** an out-of-scope call (`sql_write`).
5. A hop that tries to **widen** authority is rejected with
   `AGENTID_ATTENUATION_VIOLATION`.

All verification happens locally — no cloud IAM, no network round-trip.
