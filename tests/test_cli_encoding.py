"""Regression: `prism evaluate` crashed on Windows consoles (cp1252)
because the report contains box-drawing/check characters. The CLI now
reconfigures stdout/stderr to UTF-8 before printing."""
import io
import sys

from prism.cli import _utf8_stdio
from prism.evaluate import Report, _fmt


def test_utf8_stdio_reconfigures_cp1252_stream(monkeypatch):
    buf = io.BytesIO()
    stream = io.TextIOWrapper(buf, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", stream)
    _utf8_stdio()
    assert stream.encoding.lower().replace("_", "-") == "utf-8"
    # The exact characters that used to crash must now print.
    print("─ ✓ ← —")
    stream.flush()
    assert "✓" in buf.getvalue().decode("utf-8")


def test_evaluate_report_is_not_cp1252_encodable():
    # Documents why the reconfigure is needed: if this ever becomes
    # encodable, the report format changed and the guard can be revisited.
    rep = Report(provider="heuristic", model="rules-v1")
    try:
        _fmt(rep).encode("cp1252")
        encodable = True
    except UnicodeEncodeError:
        encodable = False
    assert not encodable
