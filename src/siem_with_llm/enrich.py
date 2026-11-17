"""Adds context to an alert: partner range, alerts per source, response size ratio."""

from __future__ import annotations

import ipaddress
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from .models import Alert, Enrichment

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def load_partner_cidrs(path: Path | None) -> list[Network]:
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
    def __init__(self, partner_networks: list[Network], window_s: int = 300):
        self._nets = list(partner_networks)
        self._window_s = window_s
        self._seen: dict[str, deque[datetime]] = defaultdict(deque)

    def _is_partner(self, src_ip: str | None) -> bool:
        if not src_ip:
            return False
        try:
            ip = ipaddress.ip_address(src_ip)
        except ValueError:
            return False
        return any(ip.version == n.version and ip in n for n in self._nets)

    def _count(self, src_ip: str | None, ts: datetime) -> int:
        if not src_ip:
            return 0
        q = self._seen[src_ip]
        q.append(ts)
        while q and (ts - q[0]).total_seconds() > self._window_s:
            q.popleft()
        return len(q)

    def enrich(self, alert: Alert, now: datetime | None = None) -> Enrichment:
        ts = alert.timestamp or now or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ratio = None
        if alert.resp_bytes is not None and alert.baseline_bytes:
            ratio = alert.resp_bytes / alert.baseline_bytes
        return Enrichment(resp_ratio=ratio, src_alert_count=self._count(alert.src_ip, ts),
                          src_is_partner=self._is_partner(alert.src_ip))
