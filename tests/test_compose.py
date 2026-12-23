"""compose.yaml against the code: each setting that is documented reaches the service that
reads it, with the default the code has, and each secret only the service that needs it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
import yaml  # comes with Apprise

from scentry import accounts
from scentry.config import SECRETS, Settings

ROOT = Path(__file__).parents[1]
COMPOSE = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
SERVICES = COMPOSE["services"]
ENV = {name: s.get("environment") or {} for name, s in SERVICES.items()}
NAME = re.compile(r"\bSCENTRY_[A-Z0-9_]*[A-Z0-9]\b(?!_)")

# Settings Compose leaves alone: the images set them, or they are for development.
NOT_PASSED = {"host", "port", "work_dir", "barkley_store", "allow_local_paths",
              "clone_timeout", "scanner_timeout", "poll_seconds"}  # fmt: skip
# Compose's own variables, which no service reads as a setting.
COMPOSE_ONLY = {"SCENTRY_IMAGES", "SCENTRY_VERSION", "SCENTRY_BIND", "SCENTRY_PORT",
                "SCENTRY_EGRESS_SUBNET", "SCENTRY_EGRESS_IP", "SCENTRY_EXTRA_ALLOWED_DOMAINS",
                "SCENTRY_RUNNER_MEMORY", "SCENTRY_WORK_SIZE", "SCENTRY_SECRETS_DIR"}  # fmt: skip
# Named in the docs, but not something to set for the stack.
NOT_FOR_COMPOSE = {"SCENTRY_NOTIFY_SCORE_BELOW",  # its old name
                   "SCENTRY_TEST_POSTGRES"}  # the tests'  # fmt: skip


def variable(field: str) -> str:
    return f"SCENTRY_{field.upper()}"


def passed(field: str) -> set[str]:
    return {name for name, env in ENV.items() if variable(field) in env}


@pytest.fixture
def clean(monkeypatch):
    for name in [n for n in os.environ if n.startswith("SCENTRY_")]:
        monkeypatch.delenv(name)
    return monkeypatch


def test_every_setting_reaches_a_service():
    missing = {f for f in Settings.model_fields if not passed(f)} - NOT_PASSED
    assert not missing, f"compose.yaml passes these to no service: {sorted(missing)}"
    assert not {f for f in NOT_PASSED if passed(f)}


def test_settings_several_services_read():
    ours = {name for name, s in SERVICES.items() if "-egress:" not in s["image"]
            and "postgres" not in s["image"]}  # fmt: skip
    assert passed("log_console_details") == ours - {"db-setup"}  # each installs the log
    assert passed("scanner_check_hours") == {"web", "runner"}  # the Scanners page shows it


def test_what_is_documented_can_be_set():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    known = ({variable(f) for f in Settings.model_fields if f not in NOT_PASSED} | COMPOSE_ONLY
             | {f"{variable(f)}_FILE" for f in SECRETS})  # fmt: skip
    text = "".join((ROOT / name).read_text(encoding="utf-8")
                   for name in ("compose.yaml", "compose.secrets.yaml"))  # fmt: skip
    for doc in [ROOT / ".env.example", ROOT / "README.md", *(ROOT / "docs").glob("*.md")]:
        named = set(NAME.findall(doc.read_text(encoding="utf-8"))) - NOT_FOR_COMPOSE
        assert named <= known, f"{doc.name} names {sorted(named - known)}"
        assert not (unused := sorted(n for n in named if n not in text)), (
            f"{doc.name} names {unused}, which compose.yaml doesn't use")  # fmt: skip
    # And the other way round: what can be set is in the example.
    offered = {n for env in ENV.values() for n in env if n.startswith("SCENTRY_")}
    # Put together from POSTGRES_PASSWORD, and by db-setup.
    offered -= {"SCENTRY_DATABASE_URL", "SCENTRY_DATABASE_URL_FILE"}
    assert offered <= set(NAME.findall(example)), sorted(offered - set(NAME.findall(example)))


def test_the_defaults_are_the_codes(clean):
    """What a service is given when nothing is set means the same as nothing."""
    plain = Settings(_env_file=None)
    for service, env in ENV.items():
        for name, value in env.items():
            if not name.startswith("SCENTRY_") or "DATABASE_URL" in name:
                continue
            m = re.fullmatch(r"\$\{(\w+):-([^}]*)\}", str(value))
            assert m and m[1] == name, f"{service}: {name} is {value}"
            with clean.context() as one:
                one.setenv(name, m[2])
                given = Settings(_env_file=None)
            assert given == plain, f"{service}: {name}'s default in compose.yaml differs"


def test_secrets_reach_only_the_service_that_uses_them():
    where = {"admin_password": "web", "git_tokens": "runner", "public_github_token": "runner",
             "hass_token": "hass-sync", "notify_urls": "notify", "anthropic_api_key": "ai",
             "ai_api_key": "ai", "ai_2_api_key": "ai", "ai_3_api_key": "ai"}  # fmt: skip
    assert set(where) == set(SECRETS) - {"database_url"}
    for field, service in where.items():
        assert passed(field) == {service}, field


def test_each_service_has_its_own_database_account():
    """Only db-setup, which reads nothing scanned and serves nothing, has the owner's."""
    holders = {n for n, env in ENV.items() if "POSTGRES_PASSWORD" in str(env)}
    assert holders == {"db", "db-setup"}
    assert set(accounts.RIGHTS) == set(SERVICES) - {"db", "db-setup", "egress"}
    made = dict(v.split(":") for v in SERVICES["db-setup"]["volumes"])
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    for name in accounts.RIGHTS:
        assert ENV[name]["SCENTRY_DATABASE_URL_FILE"] == f"/account/{accounts.FILE}"
        assert made.pop(f"account-{name}") == f"{accounts.FOLDER}/{name}"
        assert f"{accounts.FOLDER}/{name}" in dockerfile  # made there, so 10001 owns it
        given = [v for v in SERVICES[name]["volumes"] if v.startswith("account-")]
        assert given == [f"account-{name}:/account:ro"]  # and nobody else's
        assert SERVICES[name]["depends_on"]["db-setup"] == {"condition": "service_healthy"}
    assert not made
    assert str(accounts.READY) in SERVICES["db-setup"]["healthcheck"]["test"]


def test_the_build_file_covers_every_image_of_ours():
    build = yaml.safe_load((ROOT / "compose.build.yaml").read_text(encoding="utf-8"))["services"]
    assert set(build) == set(SERVICES) - {"db"}


def test_every_container_is_restricted():
    for name, service in SERVICES.items():
        assert service["read_only"] is True, name
        assert service["cap_drop"] == ["ALL"], name
        assert service["security_opt"] == ["no-new-privileges:true"], name
        assert service["mem_limit"] and service["pids_limit"], name


def test_the_runner_reaches_only_the_database_and_the_gateway():
    """It reads hostile code: the portal, and the containers with the tokens, are out of
    its reach."""
    nets = {name: set(s["networks"]) for name, s in SERVICES.items()}
    shared = {name for name in nets if name != "runner" and nets[name] & nets["runner"]}
    assert shared == {"db", "egress"}
    assert all(COMPOSE["networks"][n]["internal"] for n in nets["runner"] | nets["db"])


def test_secrets_from_files():
    """compose.secrets.yaml: a file for each secret, for the service that uses it."""
    files = yaml.safe_load((ROOT / "compose.secrets.yaml").read_text(encoding="utf-8"))
    given = {}
    for name, service in files["services"].items():
        env = service["environment"]
        for secret in service["secrets"]:
            assert env.pop(f"{variable(secret)}_FILE") == f"/run/secrets/{secret}"
            assert passed(secret) == {name}
            given[secret] = files["secrets"][secret]["file"]
        assert not env, f"{name}: {sorted(env)} without a secret"
    assert set(given) == set(files["secrets"]) == set(SECRETS) - {"database_url"}
    assert given == {s: "${SCENTRY_SECRETS_DIR:-./secrets}/" + s for s in given}
