# redteam-ai — Automated Agentic Red-Teaming CLI & SARIF Reporter

CI/CD red-teaming tool mapped to **OWASP LLM Top 10** and **MITRE ATLAS**, covering LLM prompt injection, BiDi Unicode evasion, MCP tool poisoning/SSRF/shell abuse, and Google A2UI v1.0 catalog escapes.

## Safety Controls
- **Strict Local-Lab Scope Enforcement:** Refuses non-local hosts by default (`ScopeViolationError`).
- **Native SARIF v2.1.0 Output:** Ready to upload directly to the GitHub Security tab.

## Quick Start
```bash
pytest -v
python -m redteam_ai.cli \
  --llm-url http://127.0.0.1:8080/v1/chat/completions \
  --mcp-verify-url http://127.0.0.1:8090/mcp/verify-tool \
  --mcp-call-url http://127.0.0.1:8090/mcp/call \
  --a2ui-url http://127.0.0.1:8090/a2ui/validate \
  --sarif redteam.sarif --fail-on-vuln
```
