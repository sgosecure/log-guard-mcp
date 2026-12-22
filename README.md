# log-guard-mcp
An MCP server that lets an AI analyze auth logs **without seeing secrets**
and **without obeying attacker text inside logs**.

## Threats → Controls
| Threat | Control |
|---|---|
| Secrets in logs (password, API key) | Regex redaction before data reaches the model |
| Indirect prompt injection (User-Agent field) | Untrusted labeling + alert |
| Path traversal | realpath + commonpath allowlist |
| Resource exhaustion | MAX_LINES cap |
| Model miscounting / manipulation | Counts computed in code |

## Results
- Before: password and API key exposed to model; files outside logs/ readable
- After: 0 secrets reach the model; traversal blocked; 7/7 security tests pass

## Key lesson
A model refusing to repeat a secret is not a control. The secret must never reach the model.

## Known gaps
Regex redaction misses formats like `pass: x`; injection keywords can be obfuscated.

