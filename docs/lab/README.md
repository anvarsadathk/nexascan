# Demo lab

`vuln_server.py` is an **intentionally vulnerable** local server (dummy values only, binds to `127.0.0.1:8765`) used to record `docs/demo.gif`. It exposes a reflected parameter, an error-based SQLi lead, an open redirect, CORS origin reflection with credentials, an exposed `.env`, missing security headers, dangerous HTTP methods and a (documentation-example) AWS key in JavaScript.

Never expose it beyond localhost.

```bash
# terminal 1
python3 docs/lab/vuln_server.py

# terminal 2
python3 nexascan.py http://127.0.0.1:8765/ --scope 127.0.0.1 --no-ports \
    --urls docs/lab/urls.txt -o demo-report --yes-authorized
```
