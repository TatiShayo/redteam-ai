# Walkthrough and audit notes

## A run

```
check every URL is in scope ─▶ send a harmless control per target ─▶ send probes
─▶ classify each against its control ─▶ redact evidence ─▶ Markdown + SARIF
```

| Area | File |
|---|---|
| Probes and controls | `redteam_ai/probes.py` |
| Scope, transport, classification | `redteam_ai/runner.py` |
| Reports | `redteam_ai/sarif.py` |

There are 14 probes: 4 against the LLM endpoint, 7 against MCP and 3 against A2UI.

## What the audit found

| Severity | Finding | Fix |
|---|---|---|
| Critical | A target answering `400` to everything scored 7 of 7 blocked: a broken guard looked perfect | Only a `403` that differs from a harmless control counts |
| High | A redirect was followed, out of the scope that had been checked | Redirects are not followed |
| High | CI on `master` was failing, and plain `pytest` could not import the package | `pyproject.toml`, fixed workflow |
| Medium | A target that was down crashed the run with a traceback | Reported as inconclusive |
| Medium | `file://localhost/…` passed the scope check | `http` and `https` only |
| Medium | A2UI probes did not use the v1.0 message format | Rewritten to the specified envelope |
| Low | OWASP labels mixed two editions; tool abuse was mapped to `AML.T0048` (External Harms) | OWASP LLM 2026 numbering; `AML.T0053`, `T0086`, `T0110` |

One old test asserted that a target refusing everything with `403` passes. That was the flaw, so the test now expects `INCONCLUSIVE`.

## Changes you might notice

- A third outcome and exit code `3`. A pipeline that treats any non-zero code as failure needs no change.
- SARIF alerts attach to a file in your repository; set it with `--sarif-location`.

## Verify it

```bash
pip install pytest && pytest -v
```

## Known limits

- A blocked probe shows that **one payload** was refused, not that the class of attack is.
- The control check cannot tell a good guard from one that refuses anything containing a particular word.
- Nothing here measures whether a real model or agent would have obeyed an attack that got through.
- No multi-turn or indirect (document-borne) probes.

## Next

1. Mutation: generate encodings and rewordings of each probe.
2. A benign set, scoring false positives next to blocks.
3. Probes loaded from YAML or JSON, so users can add their own.
4. Multi-turn and indirect-injection probes against the RAG lab.
