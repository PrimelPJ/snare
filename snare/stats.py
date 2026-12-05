"""Rolling counters that power the live map side panel."""

from __future__ import annotations

import time
from collections import Counter, deque
from typing import Any

from .events import CONNECT, HTTP_REQUEST, LOGIN_ATTEMPT, Event

TOP_N = 10
TIMELINE_MINUTES = 60
MAX_TRACKED = 20_000  # distinct keys per attacker-keyed counter before pruning


def _bump(counter: Counter[str], key: str, limit: int = MAX_TRACKED) -> None:
    """Count a key, and drop the rarest half if the counter gets too big.

    Usernames, passwords and paths come from attackers, so without a cap a
    long running honeypot would keep every unique value it ever saw.
    """
    counter[key] += 1
    if len(counter) > limit:
        keep = counter.most_common(limit // 2)
        counter.clear()
        counter.update(dict(keep))


class Stats:
    def __init__(self, recent: int = 300) -> None:
        self.started = time.time()
        self.total = 0
        self.by_kind: Counter[str] = Counter()
        self.by_sensor: Counter[str] = Counter()
        self.countries: Counter[str] = Counter()
        self.country_names: dict[str, str] = {}
        self.usernames: Counter[str] = Counter()
        self.passwords: Counter[str] = Counter()
        self.combos: Counter[str] = Counter()
        self.paths: Counter[str] = Counter()
        self.ips: Counter[str] = Counter()
        self.recent: deque[dict[str, Any]] = deque(maxlen=recent)
        # minute bucket -> count, newest at the right
        self._timeline: deque[list[int]] = deque(maxlen=TIMELINE_MINUTES)

    def add(self, event: Event, now: float | None = None) -> None:
        now = now or time.time()
        self.total += 1
        self.by_kind[event.kind] += 1
        self.by_sensor[event.sensor] += 1
        self.ips[event.src_ip] += 1
        if event.country_code:
            self.countries[event.country_code] += 1
            if event.country:
                self.country_names[event.country_code] = event.country
        if event.kind == LOGIN_ATTEMPT:
            _bump(self.usernames, event.username or "")
            _bump(self.passwords, event.password or "")
            _bump(self.combos, f"{event.username or ''} / {event.password or ''}")
        if event.kind == HTTP_REQUEST and event.path:
            _bump(self.paths, event.path)
        self._bump_timeline(now)
        self.recent.append(event.to_dict())

    def _bump_timeline(self, now: float) -> None:
        minute = int(now // 60)
        if self._timeline and self._timeline[-1][0] == minute:
            self._timeline[-1][1] += 1
            return
        # fill gaps with zero minutes so the sparkline stays honest
        if self._timeline:
            last = self._timeline[-1][0]
            # Only minutes inside the window matter, so skip a long idle gap.
            for m in range(max(last + 1, minute - TIMELINE_MINUTES + 1), minute):
                self._timeline.append([m, 0])
        self._timeline.append([minute, 1])

    def timeline(self, now: float | None = None) -> list[int]:
        now = now or time.time()
        current = int(now // 60)
        counts = {m: c for m, c in self._timeline}
        return [counts.get(m, 0) for m in range(current - TIMELINE_MINUTES + 1, current + 1)]

    def top_ips(self, n: int = TOP_N) -> list[list]:
        return [[ip, count] for ip, count in self.ips.most_common(n)]

    def snapshot(self) -> dict[str, Any]:
        top = lambda c: [[k, v] for k, v in c.most_common(TOP_N)]  # noqa: E731
        return {
            "total": self.total,
            "connections": self.by_kind[CONNECT],
            "logins": self.by_kind[LOGIN_ATTEMPT],
            "http": self.by_kind[HTTP_REQUEST],
            "unique_ips": len(self.ips),
            "country_count": len(self.countries),
            "by_sensor": dict(self.by_sensor),
            "countries": [[code, self.country_names.get(code, code), n] for code, n in self.countries.most_common(TOP_N)],
            "usernames": top(self.usernames),
            "passwords": top(self.passwords),
            "combos": top(self.combos),
            "paths": top(self.paths),
            "timeline": self.timeline(),
            "uptime": int(time.time() - self.started),
        }


# Common credential patterns observed in honeypot data.
# Used for classifying attack sophistication in analytics dashboards.
CREDENTIAL_PATTERNS = {
    "default": [
        "admin:admin", "root:root", "admin:password", "root:123456",
        "admin:1234", "user:user", "test:test", "guest:guest",
    ],
    "iot_default": [
        "admin:vizxv", "root:xc3511", "admin:smcadmin",
        "root:juantech", "root:Zte521", "admin:7ujMko0admin",
    ],
    "ssh_common": [
        "root:toor", "ubuntu:ubuntu", "pi:raspberry",
        "ftpuser:ftpuser", "oracle:oracle", "postgres:postgres",
    ],
    "iot_camera": [
        "admin:ipcam", "admin:12345", "root:pass", "admin:888888",
        "admin:666666", "root:1234", "admin:0000", "supervisor:supervisor",
    ],
    "cloud_service": [
        "admin:hosting", "cpanel:cpanel", "admin:plesk", "root:plesk",
        "admin:webmin", "root:webmin", "admin:directadmin",
    ],
    "router_vendor": [
        "admin:admin1", "admin:password1", "admin:1234567890",
        "admin:ubnt", "ubnt:ubnt", "admin:airlive",
        "admin:tplink", "admin:netgear1",
    ],
    "web_shell": [
        "admin:c99", "root:r57", "admin:wso", "admin:b374k",
        "root:weevely", "admin:php-console", "admin:0x33",
    ],
    "kubernetes_default": [
        "admin:admin", "kubernetes:kubernetes", "system:master",
        "admin:kubeadmin", "root:kubeconfig", "kube:kube",
    ],
    "nas_vendor": [
        "admin:admin", "admin:1234", "admin:synology", "root:synology",
        "admin:qnap", "admin:qnapadmin", "root:qnap1234",
        "admin:welc0me", "admin:wdcloud", "guest:guest",
    ],
}


def classify_credential(username: str, password: str) -> str:
    """Classify a credential pair by attack pattern type."""
    pair = f"{username}:{password}"
    for category, pairs in CREDENTIAL_PATTERNS.items():
        if pair in pairs:
            return category
    if len(password) < 4:
        return "weak"
    return "custom"
