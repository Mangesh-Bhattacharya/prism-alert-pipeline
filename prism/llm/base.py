from __future__ import annotations

import json
import re
from typing import Protocol

from pydantic import ValidationError

from ..models import Triage


class LLMError(RuntimeError):
    pass


class Provider(Protocol):
    name: str
    model: str

    async def complete(self, system: str, user: str) -> tuple[str, int, int]:
        """Return (text, prompt_tokens, completion_tokens)."""
        ...


_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.S)


def _loads(s: str) -> object:
    """json.loads, tolerating the two things models actually get wrong:
    literal newlines inside strings, and trailing commas."""
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        pass
    try:
        return json.loads(s, strict=False)
    except json.JSONDecodeError:
        pass
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", s), strict=False)


def extract_json(text: str) -> dict:
    """Pull a JSON object out of a model response.

    Models wrap JSON in fences, prepend "Here is the triage:", or emit trailing
    commentary. Parsing has to survive all three without silently accepting
    something that is not the object we asked for.
    """
    if not text or not text.strip():
        raise LLMError("empty response")
    s = text.strip()

    m = _FENCE.search(s)
    if m:
        s = m.group(1).strip()

    try:
        obj = _loads(s)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    # brace matching, so trailing prose does not break an otherwise valid object
    start = s.find("{")
    if start == -1:
        raise LLMError(f"no JSON object in response: {s[:160]!r}")
    depth, in_str, esc = 0, False, False
    for i, ch in enumerate(s[start:], start):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                frag = s[start:i + 1]
                try:
                    obj = _loads(frag)
                except json.JSONDecodeError as e:
                    raise LLMError(f"malformed JSON: {e}") from e
                if not isinstance(obj, dict):
                    raise LLMError("top-level JSON is not an object")
                return obj
    raise LLMError("unterminated JSON object")


_ALIASES = {
    "verdict": {
        "tp": "true_positive", "true positive": "true_positive", "malicious": "true_positive",
        "fp": "false_positive", "false positive": "false_positive", "benign": "benign_true_positive",
        "btp": "benign_true_positive", "benign true positive": "benign_true_positive",
        "unknown": "needs_review", "inconclusive": "needs_review", "review": "needs_review",
    },
    "severity": {"informational": "info", "none": "info", "moderate": "medium", "severe": "critical", "warning": "medium"},
    "disposition": {
        "close": "auto_close", "auto close": "auto_close", "ignore": "auto_close",
        "watch": "monitor", "investigate further": "investigate",
        "escalate to tier 2": "escalate", "isolate": "contain", "quarantine": "contain",
    },
}


def coerce(obj: dict) -> dict:
    """Normalize near-miss values before validation.

    Models return 'TP', 'informational', confidence as '0.8' or as 80. Fixing
    these deterministically is cheaper and more reliable than a repair round
    trip, and it keeps the strict schema strict.
    """
    out = dict(obj)

    for key, table in _ALIASES.items():
        v = out.get(key)
        if isinstance(v, str):
            k = v.strip().lower().replace("-", "_")
            out[key] = table.get(k, table.get(k.replace("_", " "), k))

    c = out.get("confidence")
    if isinstance(c, str):
        try:
            c = float(c.strip().rstrip("%"))
        except ValueError:
            c = None
    if isinstance(c, (int, float)):
        c = float(c)
        if c > 1.0:
            c = c / 100.0
        out["confidence"] = max(0.0, min(1.0, c))
    elif c is None:
        out["confidence"] = 0.4

    # attack techniques arrive as bare strings, dicts, or "T1003 - OS Cred Dumping"
    atk = out.get("attack") or out.get("mitre") or out.get("techniques") or []
    fixed = []
    if isinstance(atk, str):
        atk = [atk]
    for item in atk if isinstance(atk, list) else []:
        if isinstance(item, dict):
            tid = str(item.get("id") or item.get("technique_id") or "").strip()
            name = str(item.get("name") or item.get("technique") or "").strip()
            tactic = str(item.get("tactic") or "").strip()
        else:
            raw = str(item).strip()
            m = re.match(r"(T\d{4}(?:\.\d{3})?)\s*[-:–]?\s*(.*)", raw, re.I)
            if not m:
                continue
            tid, name, tactic = m.group(1), m.group(2).strip() or m.group(1), ""
        if re.fullmatch(r"T\d{4}(\.\d{3})?", tid, re.I):
            fixed.append({"id": tid.upper(), "name": name or tid.upper(), "tactic": tactic})
    out["attack"] = fixed[:6]

    for key in ("next_steps", "questions"):
        v = out.get(key) or out.get(key.replace("_", " ")) or []
        if isinstance(v, str):
            v = [s.strip(" -•\t") for s in v.split("\n") if s.strip()]
        out[key] = [str(x)[:300] for x in v if str(x).strip()][:6] if isinstance(v, list) else []

    for key, limit in (("summary", 600), ("reasoning", 2000)):
        v = out.get(key, "")
        out[key] = (str(v).strip() or "(not provided)")[:limit]

    out.setdefault("verdict", "needs_review")
    out.setdefault("severity", "medium")
    out.setdefault("disposition", "investigate")

    if out["verdict"] == "needs_review" and out.get("confidence", 0) < 0.5:
        out["abstained"] = True
    return out


def parse_triage(text: str) -> Triage:
    obj = extract_json(text)
    try:
        return Triage(**coerce(obj))
    except ValidationError as e:
        raise LLMError(f"schema validation failed: {e.errors()[:2]}") from e
