"""Wazuh custom integration: sends one alert to the siem-with-llm ingest API.

integratord runs it once per alert: argv[1] = alert file, argv[2] = api_key, argv[3] = hook_url.
Standard library only. It never retries: if the service is down the alert simply stays unjudged.
"""

import http.client
import sys
import urllib.error
import urllib.request

TIMEOUT_S = 5.0


def post_alert(alert_path: str, api_key: str, hook_url: str, timeout_s: float = TIMEOUT_S) -> int:
    with open(alert_path, "rb") as f:
        body = f.read()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(hook_url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code


def main(argv: list) -> int:
    if len(argv) < 4:
        print("usage: custom-siem-with-llm <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 1
    try:
        status = post_alert(argv[1], argv[2], argv[3])
    except (OSError, ValueError, http.client.HTTPException) as e:
        print(f"siem-with-llm: post failed: {type(e).__name__}", file=sys.stderr)
        return 1
    if not 200 <= status < 300:
        print(f"siem-with-llm: post failed: HTTP {status}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
