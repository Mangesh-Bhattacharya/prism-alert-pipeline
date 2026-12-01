from __future__ import annotations

from prism.api.app import WEB_DIR
from prism.cli import main


def test_dashboard_ships_inside_package():
    # Must live under prism/ so non-editable installs and Docker images have it.
    assert WEB_DIR.parent.name == "prism"
    assert (WEB_DIR / "index.html").is_file()


def test_serve_missing_api_key_is_a_clean_error(monkeypatch, capsys):
    for var in ("PRISM_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    # serve mirrors flags into os.environ; register them so they are restored
    for var in ("PRISM_PROVIDER", "PRISM_GENERATOR"):
        monkeypatch.setenv(var, "")
    from prism.config import settings
    monkeypatch.setattr(settings, "api_key", "")
    monkeypatch.setattr(settings, "provider", settings.provider)
    monkeypatch.setattr(settings, "port", settings.port)
    assert main(["serve", "--provider", "anthropic", "--no-generator"]) == 2
    assert "configuration error" in capsys.readouterr().err


def test_evaluate_unknown_provider_is_a_clean_error(capsys):
    assert main(["evaluate", "--provider", "bogus"]) == 2
    assert "unknown provider" in capsys.readouterr().err
