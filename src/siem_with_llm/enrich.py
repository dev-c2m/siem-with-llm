"""Adds context to an alert: block-exempt range, alerts per source, response size ratio."""

from __future__ import annotations

import bisect
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import Alert, Enrichment

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_PER_SOURCE = 10_000  # the count saturates here; bounds memory under a flood from one IP
SWEEP_EVERY = 1000


def load_block_exempt_cidrs(path: Path | None) -> list[Network]:
    """One CIDR or IP per line. `#` starts a comment, blank lines are ignored. A bare IP is /32 (/128)."""
    if path is None:
        return []
    nets: list[Network] = []
    for no, line in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError as e:
            raise ValueError(f"{path} line {no}: invalid CIDR/IP '{s}'") from e
    return nets


class Enricher:
    def __init__(self, exempt_networks: list[Network], window_s: int = 300):
        self._nets = list(exempt_networks)
        self._window = timedelta(seconds=window_s)
        self._seen: dict[str, list[datetime]] = {}  # sorted timestamps per source IP
        self._latest: datetime | None = None
        self._calls = 0

    @property
    def window_s(self) -> int:
        return int(self._window.total_seconds())

    @property
    def tracked_sources(self) -> int:
        return len(self._seen)

    def _is_block_exempt(self, src_ip: str | None) -> bool:
        if not src_ip:
            return False
        try:
            ip = ipaddress.ip_address(src_ip)
        except ValueError:
            return False
        return any(ip.version == n.version and ip in n for n in self._nets)

    def _count(self, src_ip: str | None, ts: datetime) -> int:
        """Alerts from src_ip within window_s of ts, either side: the queue may deliver alerts out of order."""
        if not src_ip:
            return 0
        if self._latest is None or ts > self._latest:
            self._latest = ts
        times = self._seen.setdefault(src_ip, [])
        bisect.insort(times, ts)
        n = bisect.bisect_right(times, ts + self._window) - bisect.bisect_left(times, ts - self._window)

        # Keep two windows of history so that a late alert still sees its neighbours.
        horizon = self._latest - 2 * self._window
        del times[:bisect.bisect_left(times, horizon)]
        del times[:-MAX_PER_SOURCE]
        if not times:
            del self._seen[src_ip]
        self._calls += 1
        if self._calls % SWEEP_EVERY == 0:
            self._sweep(horizon)
        return n

    def _sweep(self, horizon: datetime) -> None:
        for ip in [ip for ip, times in self._seen.items() if times[-1] < horizon]:
            del self._seen[ip]

    def enrich(self, alert: Alert, now: datetime | None = None, src_alert_count: int | None = None) -> Enrichment:
        """src_alert_count, if given (the service counts its queue), replaces the in-memory count."""
        if src_alert_count is None:
            ts = alert.timestamp or now or datetime.now(timezone.utc)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            src_alert_count = self._count(alert.src_ip, ts)
        ratio = None
        if alert.resp_bytes is not None and alert.baseline_bytes:
            ratio = alert.resp_bytes / alert.baseline_bytes
        return Enrichment(resp_ratio=ratio, src_alert_count=src_alert_count,
                          src_is_block_exempt=self._is_block_exempt(alert.src_ip))
