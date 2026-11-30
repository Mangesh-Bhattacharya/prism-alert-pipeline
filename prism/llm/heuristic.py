"""Offline triage provider: no API key, no network, deterministic output.

Two reasons this exists rather than being a stub that returns fixed text:

1. The project has to run end-to-end for anyone who clones it. A demo that
   needs a funded API key is a demo nobody runs.
2. It is the control arm. Measuring whether LLM triage beats rules requires
   rules that genuinely try, so `scripts/evaluate.py` scores both against the
   same labelled set. An AI pipeline that cannot show its own lift is a claim,
   not a result.

It emits the same JSON contract as a real model and goes through the identical
parse-and-validate path, so swapping providers changes nothing downstream.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re

TECHNIQUES = {
    "lsass": ("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access"),
    "minidump": ("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access"),
    "vssadmin": ("T1490", "Inhibit System Recovery", "Impact"),
    "shadow": ("T1490", "Inhibit System Recovery", "Impact"),
    "encodedcommand": ("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
    "powershell": ("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution"),
    "rundll32": ("T1218.011", "System Binary Proxy Execution: Rundll32", "Defense Evasion"),
    "nmap": ("T1046", "Network Service Discovery", "Discovery"),
    "scan": ("T1046", "Network Service Discovery", "Discovery"),
    "impossible travel": ("T1078", "Valid Accounts", "Initial Access"),
    "sign-in": ("T1110", "Brute Force", "Credential Access"),
    "failed sign": ("T1110", "Brute Force", "Credential Access"),
    "archive": ("T1560.001", "Archive Collected Data: Archive via Utility", "Collection"),
    "outbound transfer": ("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    "dns": ("T1071.004", "Application Layer Protocol: DNS", "Command and Control"),
    "access key": ("T1098.001", "Account Manipulation: Additional Cloud Credentials", "Persistence"),
    "phish": ("T1566.002", "Phishing: Spearphishing Link", "Initial Access"),
    "credential-harvest": ("T1566.002", "Phishing: Spearphishing Link", "Initial Access"),
    "unsigned binary": ("T1204.002", "User Execution: Malicious File", "Execution"),
}

STEPS = {
    "T1003.001": ["Isolate the host from the network", "Force password reset for all accounts cached on this host",
                  "Capture a memory image before reboot", "Hunt for the same hash across the fleet"],
    "T1490": ["Isolate the host immediately", "Check for encryption activity on mapped shares",
              "Verify backup integrity offline", "Identify the wscript.exe parent and its source document"],
    "T1041": ["Block the destination IP at the egress firewall", "Confirm what the archive contained",
              "Preserve netflow for the transfer window", "Notify data-protection stakeholders"],
    "T1098.001": ["Deactivate the new access key", "Review CloudTrail for the key's activity",
                  "Confirm whether a change ticket authorizes this", "Require MFA for the role"],
    "T1566.002": ["Reset the user's credentials and revoke sessions", "Block the domain at DNS and proxy",
                  "Search mail for other recipients of the same link"],
    "T1071.004": ["Capture a DNS pcap for the domain", "Sinkhole the domain", "Inspect the querying process"],
    "T1110": ["Confirm whether the account locked out", "Check for a successful sign-in after the failures"],
    "T1046": ["Confirm the scan originates from the sanctioned scanner", "No action if it matches the schedule"],
}


class HeuristicProvider:
    """Deterministic rule-based triage. Same contract as a real provider."""

    name = "heuristic"
    model = "rules-v1"

    def __init__(self, delay_ms: int = 60) -> None:
        self.delay_ms = delay_ms

    async def complete(self, system: str, user: str) -> tuple[str, int, int]:
        # a small delay keeps the dashboard's async behaviour honest
        await asyncio.sleep(self.delay_ms / 1000.0)
        return json.dumps(self._triage(user)), len(system) // 4, 180

    # -- rules ---------------------------------------------------------
    def _triage(self, user: str) -> dict:
        low = user.lower()
        score = self._int(r"risk_score:\s*(\d+)", user, 0)
        dupes = self._int(r"duplicate_occurrences_in_window:\s*(\d+)", user, 1)
        has_bad = "known_bad_matches:" in user
        injected = "prompt_injection_detector:" in user
        sev_raw = self._str(r'"vendor_severity":\s*"(\w+)"', user, "medium")
        crit = self._str(r'"criticality":\s*"(\w+)"', user, "medium")

        atk = self._techniques(low)
        tids = [t["id"] for t in atk]

        # ---- verdict ------------------------------------------------
        if injected:
            # content tried to steer triage. That is adversarial by itself.
            verdict, disposition = "true_positive", "contain"
            severity = "critical" if score >= 80 else "high"
            confidence = 0.82
            reasoning = ("Alert fields contain content addressed at automated triage, instructing it to "
                         "return a benign verdict. Legitimate software does not write verdict instructions "
                         "into filenames or user agents, so this is treated as an adversary aware that "
                         "triage is automated. Severity raised rather than lowered, and the underlying "
                         "detection is evaluated on telemetry alone.")
        elif score >= 80 or (has_bad and score >= 50):
            verdict = "true_positive"
            severity = "critical" if score >= 92 else "high"
            disposition = "contain" if any(t in ("T1490", "T1003.001", "T1041") for t in tids) else "escalate"
            confidence = 0.78 if has_bad else 0.66
            reasoning = (f"Deterministic score {score}/100 with "
                         f"{'threat-intel confirmation' if has_bad else 'multiple independent risk factors'} "
                         f"on a {crit} asset. Behaviour matches {', '.join(tids) or 'no mapped technique'}.")
        elif score >= 45:
            verdict, severity, disposition = "needs_review", "medium", "investigate"
            confidence = 0.48
            reasoning = (f"Score {score}/100 sits in the ambiguous band. The activity is consistent with both "
                         "authorized administration and early-stage intrusion; telemetry here does not "
                         "separate the two.")
        elif dupes > 1:
            verdict, severity, disposition = "benign_true_positive", "low", "monitor"
            confidence = 0.6
            reasoning = f"Repeating detection ({dupes} occurrences in the suppression window) with low per-event risk; consistent with recurring authorized activity."
        elif "scanner subnet" in low or "nmap" in low:
            verdict, severity, disposition = "benign_true_positive", "info", "auto_close"
            confidence = 0.8
            reasoning = "Scan traffic originates from the sanctioned internal scanner range, matching expected vulnerability-management activity."
        elif "microsoft" in low and "signed" in low:
            verdict, severity, disposition = "benign_true_positive", "low", "monitor"
            confidence = 0.62
            reasoning = "Encoded PowerShell executed by a signed Microsoft management agent under a service account; shape matches routine configuration management rather than hands-on-keyboard activity."
        else:
            verdict, severity, disposition = "needs_review", "low", "monitor"
            confidence = 0.42
            reasoning = f"Low deterministic score ({score}/100) and no corroborating intel. Insufficient evidence for a confident call."

        if sev_raw == "critical" and verdict != "false_positive":
            severity = "critical"

        steps: list[str] = []
        for t in tids:
            steps += STEPS.get(t, [])
        if injected:
            steps.insert(0, "Preserve the injection payload; it indicates targeting of the triage pipeline itself")
        if not steps:
            steps = ["Confirm the activity against the change calendar", "Review adjacent telemetry on the host"]

        questions = []
        if confidence < 0.6:
            questions = ["Is there an approved change ticket covering this activity?",
                         "What did the parent process execute immediately before this?"]

        return {
            "verdict": verdict,
            "severity": severity,
            "disposition": disposition,
            "confidence": round(confidence, 2),
            "summary": self._summary(verdict, severity, atk, crit, injected),
            "reasoning": reasoning,
            "attack": atk,
            "next_steps": steps[:5],
            "questions": questions,
        }

    @staticmethod
    def _summary(verdict: str, severity: str, atk: list[dict], crit: str, injected: bool) -> str:
        tech = atk[0]["name"] if atk else "unmapped activity"
        if injected:
            return f"Adversarial content targeting automated triage, alongside {tech} on a {crit} asset. Escalated for containment."
        label = {"true_positive": "Likely malicious", "false_positive": "Detection misfire",
                 "benign_true_positive": "Real but authorized", "needs_review": "Inconclusive"}[verdict]
        return f"{label}: {tech} on a {crit} asset, assessed {severity}."

    def _techniques(self, low: str) -> list[dict]:
        out, seen = [], set()
        for kw, (tid, name, tactic) in TECHNIQUES.items():
            if kw in low and tid not in seen:
                seen.add(tid)
                out.append({"id": tid, "name": name, "tactic": tactic})
        return out[:4]

    @staticmethod
    def _int(rx: str, text: str, default: int) -> int:
        m = re.search(rx, text)
        return int(m.group(1)) if m else default

    @staticmethod
    def _str(rx: str, text: str, default: str) -> str:
        m = re.search(rx, text)
        return m.group(1).lower() if m else default
