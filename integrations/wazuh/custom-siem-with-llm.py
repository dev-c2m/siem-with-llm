"""Wazuh custom integration: sends one alert to the siem-with-llm ingest API.

integratord runs it once per alert: argv[1] = alert file, argv[2] = api_key, argv[3] = hook_url.
Standard library only.

If the service is unreachable or answers 408, 429 or 5xx, the alert is kept in a spool folder
(<WAZUH_PATH>/tmp/siem-with-llm-spool, or $SIEM_WITH_LLM_SPOOL_DIR) and the script exits 1.
After the next successful post, up to SPOOL_BATCH spooled alerts are sent, oldest first. Sending one
twice is harmless: the service drops duplicates. Other answers (400, 401, 403, 413, ...) would fail
again, so those alerts are not kept.
"""

import http.client
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TIMEOUT_S = 5.0
SPOOL_ENV = "SIEM_WITH_LLM_SPOOL_DIR"
SPOOL_MAX = 5000  # alerts kept while the service is down; the oldest go first
SPOOL_BATCH = 20  # spooled alerts sent after one successful post
STALE_CLAIM_S = 600  # a claimed file this old belongs to a run that died


def post_body(body: bytes, api_key: str, hook_url: str, timeout_s: float = TIMEOUT_S) -> int:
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


def retryable(status: int) -> bool:
    return status in (408, 429) or status >= 500


def spool_dir(env, script: Path = Path(__file__).resolve()) -> Path:
    if env.get(SPOOL_ENV):
        return Path(env[SPOOL_ENV])
    # installed as <WAZUH_PATH>/integrations/custom-siem-with-llm.py
    return script.parents[1] / "tmp" / "siem-with-llm-spool"


def warn(msg: str) -> None:
    print(f"siem-with-llm: {msg}", file=sys.stderr)


def spool(folder: Path, body: bytes) -> int:
    """Keeps the alert; returns how many are waiting."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    waiting = sorted(folder.glob("*.json"))
    extra = len(waiting) - SPOOL_MAX + 1
    if extra > 0:
        for old in waiting[:extra]:
            old.unlink(missing_ok=True)
        warn(f"spool full, dropped the {extra} oldest alerts")
        waiting = waiting[extra:]
    # time first so that names sort oldest first
    name = f"{time.time_ns():020d}-{os.getpid()}-{secrets.token_hex(4)}"
    tmp = folder / f"{name}.tmp"
    tmp.write_bytes(body)
    os.replace(tmp, folder / f"{name}.json")
    return len(waiting) + 1


def _unclaimed(path: Path) -> Path:
    return path.with_name(path.name.split(".json", 1)[0] + ".json")


def _claim(path: Path) -> Path | None:
    """Renames the file so no other run sends it at the same time; None if another run got it."""
    claimed = path.with_name(f"{_unclaimed(path).name}.{os.getpid()}.sending")
    try:
        os.replace(path, claimed)
        os.utime(claimed)  # its age now tells other runs that it is being sent
    except FileNotFoundError:
        return None
    return claimed


def _due(folder: Path) -> list[Path]:
    stale = time.time() - STALE_CLAIM_S
    files = list(folder.glob("*.json"))
    for f in folder.glob("*.sending"):
        try:
            if f.stat().st_mtime < stale:
                files.append(f)
        except FileNotFoundError:
            pass
    return sorted(files, key=lambda f: f.name)


def flush(folder: Path, api_key: str, hook_url: str) -> None:
    if not folder.is_dir():
        return
    for path in _due(folder)[:SPOOL_BATCH]:
        claimed = _claim(path)
        if claimed is None:
            continue
        try:
            status = post_body(claimed.read_bytes(), api_key, hook_url)
        except (OSError, ValueError, http.client.HTTPException):
            status = 0
        if status == 0 or retryable(status):
            os.replace(claimed, _unclaimed(claimed))
            return  # still down: the rest waits for the next alert
        claimed.unlink(missing_ok=True)
        if not 200 <= status < 300:
            warn(f"spooled alert rejected: HTTP {status}; dropped")


def main(argv: list, env=None) -> int:
    env = os.environ if env is None else env
    if len(argv) < 4:
        print("usage: custom-siem-with-llm <alert_file> <api_key> <hook_url>", file=sys.stderr)
        return 1
    alert_path, api_key, hook_url = argv[1], argv[2], argv[3]
    try:
        with open(alert_path, "rb") as f:
            body = f.read()
    except OSError as e:
        warn(f"cannot read the alert file: {type(e).__name__}")
        return 1
    try:
        status = post_body(body, api_key, hook_url)
        failure = None if 200 <= status < 300 else f"HTTP {status}"
        keep = failure is not None and retryable(status)
    except (OSError, ValueError, http.client.HTTPException) as e:
        failure, keep = type(e).__name__, not isinstance(e, ValueError)
    folder = spool_dir(env)
    if failure is None:
        try:
            flush(folder, api_key, hook_url)
        except OSError as e:
            warn(f"could not send spooled alerts: {type(e).__name__}")
        return 0
    if keep:
        try:
            n = spool(folder, body)
            warn(f"post failed: {failure}; alert spooled ({n} waiting)")
        except OSError as e:
            warn(f"post failed: {failure}; could not spool the alert: {type(e).__name__}")
    else:
        warn(f"post failed: {failure}")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
