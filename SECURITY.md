# Security policy

PRISM is a defensive research prototype: it triages synthetic SOC alerts
offline by default and treats alert content as untrusted input. It is not a
production detection product.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
**Report a vulnerability** button under the repository's Security tab
(private vulnerability reporting), rather than opening a public issue.
Include the affected version or commit, reproduction steps, and impact.

Please do not include real credentials, API keys, or production alert data
in reports — synthetic examples are enough.

## Scope notes

- Prompt-injection bypasses of the guard/clamp layer are in scope: a case
  where injected alert content suppresses or downgrades an alert past the
  deterministic floor is exactly the failure this project exists to prevent.
- The static GitHub Pages demo replays a recording and has no backend.
- API keys for optional LLM providers are read from environment variables
  only; never commit them.
