"""Secrets read from files (SCENTRY_<NAME>_FILE), such as Docker's."""

from __future__ import annotations

import os

import pytest
from pydantic import ValidationError
from pydantic_settings import SettingsError

from scentry.config import SECRETS, Settings


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in [n for n in os.environ if n.upper().startswith("SCENTRY_")]:
        monkeypatch.delenv(name)


def test_each_secret_can_come_from_a_file(monkeypatch, tmp_path):
    for name in SECRETS:
        file = tmp_path / name
        file.write_text('{"github.com": "t0ken"}\n' if name == "git_tokens" else f"the-{name}\n")
        monkeypatch.setenv(f"SCENTRY_{name.upper()}_FILE", str(file))
    s = Settings(_env_file=None)
    assert s.git_tokens == {"github.com": "t0ken"}
    for name in set(SECRETS) - {"git_tokens"}:
        assert getattr(s, name) == f"the-{name}"  # without the line's end


def test_which_one_wins(monkeypatch, tmp_path):
    file, env = tmp_path / "hass", tmp_path / "test.env"
    file.write_text("from the file")
    env.write_text(f"SCENTRY_HASS_TOKEN=from .env\nSCENTRY_ADMIN_PASSWORD_FILE={file}\n")
    assert Settings(_env_file=env).hass_token == "from .env"
    assert Settings(_env_file=env).admin_password == "from the file"
    monkeypatch.setenv("SCENTRY_ADMIN_PASSWORD", "from the environment")
    assert Settings(_env_file=env).admin_password == "from the environment"  # before .env's
    monkeypatch.setenv("SCENTRY_HASS_TOKEN", "from the environment")
    monkeypatch.setenv("SCENTRY_HASS_TOKEN_FILE", str(file))
    assert Settings(_env_file=env).hass_token == "from the file"
    assert Settings(_env_file=env, hass_token="given").hass_token == "given"
    file.write_text("\n")  # empty: as if there were none
    assert Settings(_env_file=env).hass_token == "from the environment"
    monkeypatch.setenv("SCENTRY_HASS_TOKEN_FILE", "")  # as Compose passes a variable not set
    assert Settings(_env_file=env).hass_token == "from the environment"


def test_a_file_that_cannot_be_used_is_named(monkeypatch, tmp_path):
    monkeypatch.setenv("SCENTRY_HASS_TOKEN_FILE", str(tmp_path / "none"))
    with pytest.raises(SettingsError, match=r"SCENTRY_HASS_TOKEN_FILE: .*none can't be read "
                                            r"\(FileNotFoundError\).* user 10001"):  # fmt: skip
        Settings(_env_file=None)
    monkeypatch.delenv("SCENTRY_HASS_TOKEN_FILE")
    tokens = tmp_path / "tokens"
    tokens.write_text("ghp_not-json")
    monkeypatch.setenv("SCENTRY_GIT_TOKENS_FILE", str(tokens))
    with pytest.raises(SettingsError, match="SCENTRY_GIT_TOKENS_FILE names isn't JSON") as e:
        Settings(_env_file=None)
    assert e.value.__suppress_context__


def test_a_wrong_setting_is_not_printed(monkeypatch):
    monkeypatch.setenv("SCENTRY_GIT_TOKENS", '["ghp_in-the-wrong-form"]')
    with pytest.raises(ValidationError, match="git_tokens") as e:
        Settings(_env_file=None)
    assert "ghp_in" not in str(e.value)
