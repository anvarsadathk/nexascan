# Demo lab

`vuln_server.py` is an **intentionally vulnerable** local server (dummy values only, binds to `127.0.0.1:8765`) used to record `docs/demo.gif`. It exposes a reflected parameter, an error-based SQLi lead, an open redirect, a simulated path-traversal read, an SSRF-looking parameter, CORS origin reflection with credentials, an exposed `.env`, an `alg=none` JWT cookie, GraphQL introspection, missing security headers, dangerous HTTP methods, a revealing `robots.txt`, a documentation-example AWS key in JavaScript, an `/account` page that skips its auth check, and a correctly protected `/private` page (cookie `session=lab-session`).

Never expose it beyond localhost.

```bash
# terminal 1
python3 docs/lab/vuln_server.py

# terminal 2 (unauthenticated)
python3 nexascan.py http://127.0.0.1:8765/ --scope 127.0.0.1 --no-ports --yes-authorized

# terminal 2 (authenticated: adds the auth-diff check, /account is flagged, /private is not)
python3 nexascan.py http://127.0.0.1:8765/ --scope 127.0.0.1 --no-ports \
    --cookie "session=lab-session" --yes-authorized
```
