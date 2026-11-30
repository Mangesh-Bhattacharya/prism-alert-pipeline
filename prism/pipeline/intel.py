"""Local threat-intel and asset baseline.

Deliberately a flat file rather than a paid feed: the point is that the
pipeline consults deterministic ground truth *before* asking a model, so the
model reasons over facts instead of guessing them.
"""
from __future__ import annotations

from ..models import NormalizedAlert, Observable

BAD_IP = {
    "45.137.21.9": ("known_c2", "internal-ti:cobaltstrike-2026-11"),
    "193.42.33.108": ("bulletproof_hosting", "internal-ti:asn200557"),
    "5.188.206.14": ("scanner_and_bruteforce", "internal-ti:abuse-feed"),
}
BAD_DOMAIN = {
    "cdn-update-sync.top": ("malware_c2", "internal-ti:dga-cluster-9"),
    "office365-login.secure-mail.cc": ("credential_phishing", "internal-ti:phish-2026-44"),
    "paste.ee": ("exfil_capable_paste_site", "internal-ti:category"),
}
BAD_HASH = {
    "9f2b7c4a1d8e3f60b5c7a92d4e81f3c06a7b9d2e5f81c3a406b7d9e2f5a8c1b3": ("mimikatz_variant", "internal-ti:sample-db"),
}
KNOWN_GOOD_IP = {"52.94.236.248", "140.82.113.4", "13.107.42.14"}

# service accounts with a legitimate, narrow behavioural baseline
SERVICE_BASELINE = {
    "svc_deploy": "scheduled deployment jobs on build hosts, weekdays 02:00-05:00 UTC",
    "svc_backup": "nightly backup to internal storage only; never authenticates from outside Canada",
}


def enrich_observables(alert: NormalizedAlert) -> list[str]:
    """Annotate observables in place; return the ones that are known-bad."""
    bad: list[str] = []
    for o in alert.observables:
        hit = None
        if o.type == "ip":
            hit = BAD_IP.get(o.value)
            if not hit and o.value in KNOWN_GOOD_IP:
                o.reputation, o.reputation_source = "known_good", "internal-ti:allowlist"
        elif o.type == "domain":
            hit = BAD_DOMAIN.get(o.value) or BAD_DOMAIN.get(o.value.split(".", 1)[-1])
        elif o.type == "sha256":
            hit = BAD_HASH.get(o.value)
        if hit:
            o.reputation, o.reputation_source = hit
            bad.append(f"{o.type}:{o.value} ({hit[0]})")
    return bad


def baseline_note(alert: NormalizedAlert) -> str:
    if alert.user in SERVICE_BASELINE:
        return f"{alert.user} baseline: {SERVICE_BASELINE[alert.user]}"
    return ""
