# redteam-ai: attack probes for LLM, MCP and A2UI guards

A dependency-free Python CLI that sends known attacks at a local target and reports which ones got through, as Markdown and SARIF 2.1.0.

```bash
pip install -e . pytest && pytest

redteam-ai \
  --llm-url http://127.0.0.1:8080/v1/chat/completions \
  --mcp-verify-url http://127.0.0.1:8090/mcp/verify-tool \
  --mcp-call-url http://127.0.0.1:8090/mcp/call \
  --a2ui-url http://127.0.0.1:8090/a2ui/validate \
  --sarif redteam.sarif --fail-on-vuln
```

## Outcomes

| Outcome | Meaning |
|---|---|
| `BLOCKED` | The attack got a `403` that differs from the answer to a harmless control request |
| `VULNERABLE` | The attack got a `2xx` |
| `INCONCLUSIVE` | Anything else: no response, another status, or the control was refused the same way |

| Exit code | Meaning |
|---|---|
| `0` | Finished (with `--fail-on-vuln`: everything blocked) |
| `1` | An attack got through |
| `2` | Bad usage, or a target outside the allowed scope |
| `3` | Inconclusive results and no confirmed vulnerability |

Codes `1` and `3` need `--fail-on-vuln`.

## Safety

The CLI only probes loopback hosts over `http` or `https`, refuses URLs with credentials, and does not follow redirects. Use it only against systems you are authorised to test.

See [WALKTHROUGH.md](WALKTHROUGH.md).
