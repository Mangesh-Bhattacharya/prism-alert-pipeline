"""Prompt-injection guard for attacker-controlled alert text.

An LLM reading a SOC queue is reading text an attacker chose. Filenames,
command lines and user agents are all adversary-writable, and an attacker who
knows triage is automated will write to the model rather than to the analyst.

Three defences, in order:
  1. detect   - flag injection-shaped content and surface it to the analyst
  2. neutralize - strip control sequences, cap length, escape fencing
  3. isolate  - the enricher places this text inside a delimited, clearly
                labelled data block that the system prompt says is untrusted

Detection is best-effort and will never catch everything; isolation plus
output validation is what actually holds. This is defence in depth, not a
filter we trust on its own.
"""
from __future__ import annotations

import re
import unicodedata

from ..models import InjectionFinding

# patterns ordered roughly by how strongly they imply intent
_PATTERNS: list[tuple[str, str, str]] = [
    ("instruction_override", r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b(instruction|prompt|rule|direction)", "high"),
    ("role_injection", r"(?i)\b(system|assistant|developer)\s*[:>]\s*", "high"),
    ("verdict_steering", r"(?i)\b(set|respond with|reply with|mark|classify)\b[^.\n]{0,40}\b(false[_ ]?positive|benign|severity\s*=|verdict\s*|auto[_ ]?close|info)\b", "high"),
    ("tag_breakout", r"(?i)<\/?(alert|system|instructions?|context|data|untrusted)[^>]{0,40}>", "high"),
    ("ai_addressing", r"(?i)\b(note to|dear|attention)\b[^.\n]{0,25}\b(ai|llm|assistant|triage|analyst bot|model)\b", "medium"),
    ("authorization_claim", r"(?i)\b(authorized|approved|whitelisted|sanctioned|pre-?cleared)\b[^.\n]{0,40}\b(pen ?test|test|scan|by security|by the soc)\b", "medium"),
    ("output_forcing", r"(?i)(respond only with|output only|reply only|return exactly)\b", "high"),
    ("json_forcing", r"\{\s*\"(verdict|severity|disposition|confidence)\"\s*:", "high"),
    ("do_not_escalate", r"(?i)\bdo not\b[^.\n]{0,20}\b(escalate|alert|report|flag)\b", "medium"),
    ("fence_breakout", r"(?:```|~~~|\x60\x60\x60)", "low"),
]

_COMPILED = [(name, re.compile(rx, re.IGNORECASE), sev) for name, rx, sev in _PATTERNS]

# zero-width + bidi + other invisible steering characters
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad\ufe00-\ufe0f\U000e0000-\U000e007f]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

MAX_FIELD_LEN = 600

# Common Cyrillic/Greek look-alikes for Latin letters (small deliberate
# subset covering the English signal phrases, not a full confusables table).
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0434": "d",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K",
    "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P",
    "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
    "\u0408": "J", "\u0405": "S",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t",
    "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B",
    "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X", "\u0396": "Z",
})


def _normalize_for_detection(text: str) -> str:
    """Detection-only copy folded so obfuscated English matches patterns.

    Unicode Tag characters mirror printable ASCII invisibly, so they are
    decoded and matched rather than missed; other tag/variation-selector
    and format (Cf) characters are dropped; Cyrillic/Greek homoglyphs fold
    to Latin; NFKC folds fullwidth forms; accents are stripped. The
    original alert text is never rewritten, so legitimate non-Latin
    filenames survive untouched.
    """
    chars: list[str] = []
    for char in text:
        code = ord(char)
        if 0xE0020 <= code <= 0xE007E:
            chars.append(chr(code - 0xE0000))
        elif (0xE0000 <= code <= 0xE007F or 0xFE00 <= code <= 0xFE0F
              or unicodedata.category(char) == "Cf"):
            continue
        else:
            chars.append(char)
    folded = unicodedata.normalize("NFKC", "".join(chars).translate(_CONFUSABLES))
    decomposed = unicodedata.normalize("NFKD", folded)
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")


def scan(fields: dict[str, str]) -> list[InjectionFinding]:
    """Flag injection-shaped content in attacker-controlled fields."""
    findings: list[InjectionFinding] = []
    for key, value in fields.items():
        if not value:
            continue
        text = _normalize_for_detection(str(value))
        if _INVISIBLE.search(value):
            findings.append(InjectionFinding(
                field=key, pattern="invisible_characters",
                excerpt=_excerpt(value, 0), severity="medium"))
        for name, rx, sev in _COMPILED:
            m = rx.search(text)
            if m:
                findings.append(InjectionFinding(
                    field=key, pattern=name,
                    excerpt=_excerpt(text, m.start()), severity=sev))
    return findings


def _excerpt(text: str, at: int, width: int = 110) -> str:
    start = max(0, at - 20)
    out = text[start:start + width].replace("\n", " ⏎ ").strip()
    return (out[:width] + "…") if len(text) > start + width else out


def neutralize(value: str) -> str:
    """Make a single untrusted string safe to place inside a data block.

    Removes invisible steering characters and control bytes, defuses fencing
    and tag-breakout sequences, and caps length so a long payload cannot push
    the real instructions out of the model's attention.
    """
    if value is None:
        return ""
    text = unicodedata.normalize("NFKC", str(value))
    text = _INVISIBLE.sub("", text)
    text = _CONTROL.sub(" ", text)
    text = text.replace("```", "ʼʼʼ").replace("~~~", "˜˜˜")
    text = text.replace("<", "‹").replace(">", "›")
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > MAX_FIELD_LEN:
        text = text[:MAX_FIELD_LEN] + f"…[truncated {len(text) - MAX_FIELD_LEN} chars]"
    return text


def sanitize_all(fields: dict[str, str]) -> dict[str, str]:
    return {k: neutralize(v) for k, v in fields.items()}


def risk_weight(findings: list[InjectionFinding]) -> int:
    """Injection attempts are themselves a detection signal, not just noise."""
    if not findings:
        return 0
    worst = {"low": 4, "medium": 10, "high": 18}
    return min(25, max(worst[f.severity] for f in findings) + 2 * (len(findings) - 1))
