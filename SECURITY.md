# Security Policy

nexascan is a security tool, so flaws in nexascan itself matter. Thank you for helping keep it safe.

## Supported versions

| Version | Supported |
|---------|-----------|
| 2.x     | Yes       |
| 1.x     | No. Please upgrade: v1 followed redirects without re-checking scope, which v2.0.0 fixes. |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Use either channel:

1. **GitHub private vulnerability reporting:** the "Report a vulnerability" button under the repository's **Security** tab.
2. **Email:** anvarsadathk@nexasec.in with the subject `nexascan security`.

Please include:

- the nexascan version (`python3 nexascan.py --version`) and your Python version
- the command line used (redact any real cookies, tokens or targets)
- steps to reproduce, ideally against a local server such as `docs/lab/vuln_server.py`
- what you expected, what happened, and the impact you see

### What to expect

- Acknowledgement within **3 business days**.
- An initial assessment within **7 days**.
- A fix or mitigation plan for confirmed issues, with a target of **30 days** for high-severity reports.
- Credit in the release notes if you want it (tell us how you would like to be named).

## What counts as a vulnerability in nexascan

nexascan's central safety promise is **scope enforcement**. These are in scope and treated as high priority:

- **Scope bypass:** any way to make nexascan send an active request to a host outside `--scope` (including via redirects, crawled links, URL parsing tricks, DNS rebinding, userinfo or port confusion, or non-HTTP schemes).
- **Credential leakage:** any path by which `--cookie` / `--header` values reach an out-of-scope host, a passive third-party source, a log line, or a report file.
- **Report injection:** markup or script injection in the generated HTML, Markdown or SARIF reports from attacker-controlled target content (page text, headers, URLs, robots.txt, JWT claims).
- **Unsafe handling of hostile targets:** crashes, hangs or resource exhaustion caused by a malicious server response, or code execution on the machine running the scan.
- **Unintended destructive behaviour:** nexascan is detection-only. Anything that makes it modify, exploit or persist on a target is a bug.

## Out of scope

- Findings that nexascan reports about *your* targets. Those belong to the target's owner, not to this project.
- Missing hardening on the demo lab server (`docs/lab/vuln_server.py`). It is intentionally vulnerable and must only ever run on `127.0.0.1`.
- Reports that require running nexascan against systems you do not have permission to test.
- False positives and false negatives in detection logic. Please open a normal issue for those.
- Denial of service through an extreme `--threads` / `--rate-limit` configuration chosen by the operator.

## Safe harbor

We will not pursue or support legal action against good-faith research that follows this policy: test only against your own systems or local lab servers, avoid privacy violations and service disruption, and give us reasonable time to fix an issue before public disclosure. This policy covers nexascan's code only; it grants no permission to scan any third-party system.

## Responsible use

nexascan runs **active** checks. Use it only on assets you own or have explicit written permission to test. The `--yes-authorized` flag exists to make that decision explicit, and operators are responsible for staying in scope and within the law.

## Operator tips

- Keep credentials out of shell history: read them from an environment variable or a file, for example `--cookie "$NEXA_COOKIE"`.
- Use `--rate-limit` on production-like targets.
- Treat report files as sensitive: they list a target's weaknesses.
- Review findings by hand before reporting them to a program or client.
