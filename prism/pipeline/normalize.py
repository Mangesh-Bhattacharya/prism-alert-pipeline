"""Vendor-shaped events -> NormalizedAlert.

Each source speaks its own dialect. The normalizer is the only place that
knows those dialects, and critically it is where attacker-controlled text is
separated from trustworthy telemetry.
"""
from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

from ..models import Asset, NormalizedAlert, Observable, Severity
from ..sources.scenarios import HOSTS

# fields an attacker can influence the contents of
UNTRUSTED_FIELDS = {
    "command_line", "user_agent", "file_name", "url", "process_name",
    "referrer", "subject", "target_principal",
}

_SEV = {
    "informational": Severity.INFO, "info": Severity.INFO,
    "low": Severity.LOW, "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM,
    "high": Severity.HIGH, "critical": Severity.CRITICAL, "severe": Severity.CRITICAL,
}

_HOST_INDEX = {h[0]: h for h in HOSTS}

_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_URL = re.compile(r"https?://[^\s\"'<>]{4,300}", re.I)


def _sev(v: Any) -> Severity:
    return _SEV.get(str(v).strip().lower(), Severity.MEDIUM)


def is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _asset(ev: dict[str, Any]) -> Asset:
    name = ev.get("device_name") or ev.get("dest_host") or ev.get("hostname")
    ip = ev.get("device_ip") or ev.get("src_ip") or ev.get("dest_ip")
    if name and name in _HOST_INDEX:
        h = _HOST_INDEX[name]
        return Asset(hostname=h[0], ip=h[1], owner=h[2], criticality=h[3], environment=h[4], tags=[h[2]])
    return Asset(hostname=name, ip=ip)


def _observables(ev: dict[str, Any]) -> list[Observable]:
    obs: list[Observable] = []
    seen: set[tuple[str, str]] = set()

    def add(t: str, v: str | None, role: str = "unknown") -> None:
        if not v:
            return
        v = str(v).strip()
        if not v or (t, v.lower()) in seen:
            return
        seen.add((t, v.lower()))
        obs.append(Observable(type=t, value=v, role=role, internal=is_internal(v) if t == "ip" else False))

    add("ip", ev.get("src_ip"), "source")
    add("ip", ev.get("dest_ip"), "destination")
    add("ip", ev.get("device_ip"), "subject")
    add("host", ev.get("device_name") or ev.get("dest_host"), "subject")
    add("user", ev.get("account"), "subject")
    add("domain", ev.get("domain"), "destination")
    add("url", ev.get("url"), "destination")
    add("sha256", ev.get("sha256"), "object")
    add("process", ev.get("process_name"), "object")

    # IOCs hiding inside free text
    blob = " ".join(str(ev.get(k, "")) for k in ("command_line", "url", "file_name"))
    for m in _SHA256.findall(blob):
        add("sha256", m, "object")
    for m in _URL.findall(blob):
        add("url", m, "destination")
    return obs


def normalize(ev: dict[str, Any]) -> NormalizedAlert:
    source = ev.get("_source", "unknown")
    vendor = ev.get("_vendor", "unknown")

    rule_id = str(ev.get("detection_id") or ev.get("signature_id") or "UNKNOWN")
    rule_name = str(ev.get("title") or ev.get("signature") or "Unnamed detection")

    untrusted = {
        k: str(v)[:1200]
        for k, v in ev.items()
        if k in UNTRUSTED_FIELDS and v not in (None, "")
    }

    skip = {"_source", "_vendor", "detection_id", "signature_id", "severity"}
    fields = {
        k: v for k, v in ev.items()
        if k not in skip and k not in UNTRUSTED_FIELDS and v not in (None, "")
    }

    return NormalizedAlert(
        source=source,
        vendor=vendor,
        rule_id=rule_id,
        rule_name=rule_name[:200],
        raw_severity=_sev(ev.get("severity")),
        description=str(ev.get("description", ""))[:500],
        asset=_asset(ev),
        user=ev.get("account"),
        observables=_observables(ev),
        untrusted=untrusted,
        fields=fields,
        raw=ev,
        event_time=float(ev.get("_ts", time.time())),
    )
