"""Settings, all from SCENTRY_* environment variables (lists and maps are JSON)."""

from __future__ import annotations

import json
import math
import tempfile
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, PrivateAttr, model_validator
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    SettingsConfigDict,
    SettingsError,
)

# The settings that hold a secret. The log blanks their values (logs.secrets_of), and each
# can come from a file instead: SCENTRY_<NAME>_FILE says which one (a Docker secret's, say),
# so that the value isn't among the container's settings, which `docker inspect` shows.
SECRETS = ("database_url", "admin_password", "git_tokens", "public_github_token", "hass_token",
           "notify_urls", "anthropic_api_key", "ai_api_key", "ai_2_api_key",
           "ai_3_api_key")  # fmt: skip


class SecretFiles(PydanticBaseSettingsSource):
    """The secrets whose files `variables` name (the environment, or .env). A file wins
    over the variable that holds the value itself; an empty one doesn't."""

    def __init__(self, settings_cls: type[BaseSettings],
                 variables: Mapping[str, str | None]) -> None:  # fmt: skip
        super().__init__(settings_cls)
        self.variables = variables

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        path = (self.variables.get(f"scentry_{field_name}_file") or "").strip()
        if not path:
            return None, field_name, False
        try:
            text = Path(path).read_text("utf-8").strip()
        except (OSError, ValueError) as e:
            raise SettingsError(
                f"SCENTRY_{field_name.upper()}_FILE: {path} can't be read ({type(e).__name__}). "
                "Scentry's containers run as user 10001, who has to be able to.") from e
        return text or None, field_name, self.field_is_complex(field)

    def __call__(self) -> dict[str, Any]:
        found = {}
        for name in SECRETS:
            value, _, is_json = self.get_field_value(self.settings_cls.model_fields[name], name)
            if value is None:
                continue
            if is_json:
                try:
                    value = json.loads(value)
                except ValueError:  # its message quotes nothing, but its traceback would
                    raise SettingsError(
                        f"The file SCENTRY_{name.upper()}_FILE names isn't JSON.") from None
            found[name] = value
        return found


ReasoningEffort = Literal["", "none", "minimal", "low", "medium", "high", "xhigh", "max"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SCENTRY_", env_file=".env", extra="ignore", env_ignore_empty=True,
        hide_input_in_errors=True,  # a value that's wrong may be a token in the wrong form
    )  # fmt: skip

    @classmethod
    def settings_customise_sources(cls, settings_cls, init_settings, env_settings,
                                   dotenv_settings, file_secret_settings):  # fmt: skip
        return (init_settings,
                SecretFiles(settings_cls, env_settings.env_vars), env_settings,
                SecretFiles(settings_cls, dotenv_settings.env_vars), dotenv_settings)  # fmt: skip

    database_url: str = "sqlite:///./scentry.db"

    # --- web sign-in -------------------------------------------------------------
    # basic: one admin account. proxy: trust a user header from a reverse proxy
    # (Authelia, Authentik, oauth2-proxy). none: no sign-in at all.
    auth_mode: Literal["basic", "proxy", "none"] = "basic"
    admin_user: str = "admin"
    admin_password: str = ""
    proxy_user_header: str = "Remote-User"
    # The addresses allowed to set it: whoever connects from one is whoever the header
    # says, so this is the proxy's own address, not a network others are on.
    trusted_proxies: list[str] = Field(default_factory=list)
    # Run directly, the portal listens on this computer only. The web image sets
    # SCENTRY_HOST to every interface: there, compose decides where it's published.
    host: str = "127.0.0.1"
    port: int = 8080

    # --- fetching ----------------------------------------------------------------
    # {"github.com": "<token>"}: a token is only ever sent to the host it is keyed by.
    git_tokens: dict[str, str] = Field(default_factory=dict)
    # Optional token with no scopes, used only to lift GitHub's API rate limit for Barkley:
    # it fetches public Home Assistant repositories, and asks for Home Assistant's releases.
    public_github_token: str = ""
    allow_local_paths: bool = False
    clone_timeout: int = 300
    # A repository bigger than this on GitHub (its history, packed) is fetched as its
    # latest commit only, as is one whose full clone takes longer than clone_timeout or
    # doesn't fit in the work space: Gitleaks then looks at that commit's files, not at
    # older commits.
    full_clone_max_mb: int = 200

    # --- scanning ----------------------------------------------------------------
    work_dir: str = Field(default_factory=tempfile.gettempdir)
    scanner_timeout: int = 900
    # Which repositories' dependencies OSV-Scanner compares here, with osv.dev's advisories
    # downloaded once a day, instead of asking osv.dev about each by name: "private" (and
    # any not known to be public), "always" or "never".
    osv_offline: Literal["private", "always", "never"] = "private"
    disabled_scanners: list[str] = Field(default_factory=list)
    semgrep_config: str = "p/default"
    # False: ignore files and inline "nosemgrep"/"nosec" comments in a repository are
    # not honoured, so a repository can't hide code from the scanners. Suppress in the
    # portal instead, where it is recorded with a reason and an expiry.
    honor_repo_ignores: bool = False
    # How often the runner asks GitHub and PyPI for the newest release of each scanner, to
    # show on the Scanners page (it never installs one). 0: only when asked there.
    scanner_check_hours: int = 24
    poll_seconds: int = 5
    # Barkley's scan store, which keeps the packages each scan resolved. The runner
    # image sets it (on the /cache volume); unset, there are no advisory re-checks.
    barkley_store: str = ""
    # Where Home Assistant runs, for Barkley's Exposure reading: home (only you and your
    # household can reach it), shared (a shared or work network: Exposure counts 1.25
    # times) or internet (reachable from outside, through a port forward or a tunnel:
    # 1.5 times, and a library vulnerability keeps its own severity instead of medium at
    # most). Changing it to or from internet rescans every installed and offered version.
    ha_network: Literal["home", "shared", "internet"] = "home"
    # How often the advisories of each installed and offered version are asked again
    # (seconds of work, no code fetched). 0: never.
    recheck_hours: int = 24
    # How often each of my repositories' branch is asked for new commits (git ls-remote:
    # one small request, nothing downloaded); a new one is scanned. 0: never.
    commit_poll_minutes: int = 15

    # --- Home Assistant sync (the hass-sync service) -------------------------------
    # Unset: off. The token is a long-lived access token of an administrator (HA lists
    # the Marketplace only for admins); a dedicated user for Scentry is best.
    hass_url: str = ""
    hass_token: str = ""
    hass_verify_tls: bool = True
    hass_ca_file: str = ""  # a CA bundle for a self-signed HA certificate
    hass_poll_seconds: int = 600  # fallback read of the installed list
    hass_scan_interval_hours: int = 168  # rescans of each installed version

    # --- notifications (the notify service) -----------------------------------------
    # Apprise URLs (https://github.com/caronc/apprise/wiki), separated by spaces or
    # commas: ntfy://, gotify://, discord://, tgram://, mailto://, pover://, json://...
    # Unset: off. They hold secrets, so only the notify service is given them.
    notify_urls: str = ""
    # An HA app is announced when Barkley finds a sign of a threat (Grrrrr, BORK BORK
    # BORK), and when its Exposure is this or higher: high (Needs a leash), medium (Needs
    # training as well) or none (only threats).
    notify_exposure: Literal["medium", "high", "none"] = "high"
    # A number here is SCENTRY_NOTIFY_SCORE_BELOW's, kept when the variable was renamed:
    # it is read as a level (level_for_score), and the notifier warns.
    _notify_score_was: str | None = PrivateAttr(default=None)
    notify_min_severity: Literal["critical", "high", "medium", "low"] = "high"  # my code
    notify_bugs: bool = False  # my code: bugs and code quality too, not only security
    notify_clean_updates: bool = False  # also announce offered updates that look fine
    notify_failures: bool = True  # a target whose scans start failing
    notify_max_wait_minutes: int = 15  # wait for the queue to drain, at most this long
    # "full": what was found, where; "minimal": what kind of notice and a link to the
    # portal, nothing about the code (for a service you'd rather didn't learn it).
    notify_detail: Literal["full", "minimal"] = "full"
    public_url: str = ""  # the portal's address, for links in messages

    # --- AI explanations (the ai service) --------------------------------------------
    # Who answers: anthropic (Claude: needs anthropic_api_key), ollama (a model on an
    # Ollama server), llamacpp (llama.cpp's llama-server), or openai (any
    # OpenAI-compatible chat API: OpenAI, Gemini, OpenRouter, LM Studio, vLLM). Not set
    # up: off, and the portal offers no explanations. Only the ai service is given these.
    # Nothing is sent until someone asks for an explanation.
    ai_provider: Literal["anthropic", "ollama", "llamacpp", "openai"] = "anthropic"
    anthropic_api_key: str = ""
    # anthropic: claude-opus-5-5 unless set; llamacpp: the one llama-server serves unless
    # set; the others need one
    ai_model: str = ""
    # ollama: http://host.docker.internal:11434 unless set; llamacpp:
    # http://host.docker.internal:8080; openai: https://api.openai.com/v1
    ai_base_url: str = ""
    ai_api_key: str = ""  # openai, llamacpp: the server's key, if it wants one
    ai_context: int = 32768  # ollama: the context size (tokens) to load the model with
    # Seconds to wait for one answer; llamacpp, whose answers are streamed: for the model
    # to write the next piece of it (or of its thinking).
    ai_timeout: int = 600
    # Requests per day (UTC), 0 for no limit; further requests wait for the next day. One
    # a hosted API turns down (overloaded, over a quota) counts too, as the API may count
    # it; one that can't reach it doesn't.
    ai_daily_limit: int = 50
    # openai: how much the model is asked to think before it answers (reasoning_effort).
    # Unset: not sent, as not every server takes it, and the server's own default holds.
    ai_reasoning_effort: ReasoningEffort = ""
    # Up to two more models, set up the same way (SCENTRY_AI_2_PROVIDER and so on): the
    # portal then asks which one to explain with, and shows each one's answer. Unused while
    # its provider is empty. Each has its own daily limit; the context and timeout above
    # are shared. A Claude slot without a key of its own uses SCENTRY_ANTHROPIC_API_KEY.
    ai_2_provider: Literal["", "anthropic", "ollama", "llamacpp", "openai"] = ""
    ai_2_model: str = ""
    ai_2_base_url: str = ""
    ai_2_api_key: str = ""
    ai_2_daily_limit: int = 50
    ai_2_reasoning_effort: ReasoningEffort = ""
    ai_3_provider: Literal["", "anthropic", "ollama", "llamacpp", "openai"] = ""
    ai_3_model: str = ""
    ai_3_base_url: str = ""
    ai_3_api_key: str = ""
    ai_3_daily_limit: int = 50
    ai_3_reasoning_effort: ReasoningEffort = ""
    # Review each new scan without being asked: "off", "all" (every model set up), or one
    # model, by its number (1, 2, 3). A target can say otherwise in its settings. A scan
    # whose result is the same as the one before, which was reviewed, isn't reviewed again.
    ai_auto_review: Literal["off", "all", "1", "2", "3"] = "off"
    # Whether each model runs on this machine or network (SCENTRY_AI_LOCAL,
    # SCENTRY_AI_2_LOCAL...). Unset: worked out from its address (ai_providers.is_local).
    # Findings of a repository not known to be public go to local models only, unless its
    # page says otherwise; and what goes to a model elsewhere is scrubbed (privacy.py).
    # One Ollama runs in its cloud is never local, whatever this says.
    ai_local: bool | None = None
    ai_2_local: bool | None = None
    ai_3_local: bool | None = None
    # Words never sent to a model elsewhere, separated by commas: an organisation's name,
    # internal host or project names. Each is sent as "[private]".
    ai_private_words: str = ""

    # --- what is kept -----------------------------------------------------------------
    # Scans older than this (days) are removed, with their AI reviews, except each
    # target's latest and any a finding still points to; an earlier answer kept beside a
    # newer one (to compare) goes too. 0: kept for good.
    keep_days: int = 0

    # --- the log (System > Log in the portal) ------------------------------------------
    # Each service also keeps its messages in the database, to search in one place. The
    # web service clears out those older than this (days).
    log_days: int = 14
    # Also print a message's details (what a model's server sent back, the answer that
    # couldn't be used: text from scanned code) to the container's output. Off: the Log
    # page has them, the output only each message's first line.
    log_console_details: bool = False

    @model_validator(mode="wrap")
    @classmethod
    def _read_an_old_score(cls, data: Any, handler: Any) -> Settings:
        was = data.get("notify_exposure") if isinstance(data, dict) else None
        level = level_for_score(was)
        if level is not None:
            data = {**data, "notify_exposure": level}
        settings = handler(data)
        settings._notify_score_was = str(was).strip() if level is not None else None
        return settings

    @property
    def notify_score_was(self) -> str | None:
        """The score SCENTRY_NOTIFY_EXPOSURE was given, when it was given one."""
        return self._notify_score_was


def level_for_score(value: Any) -> str | None:
    """The Exposure level for a score threshold from before Barkley 0.15 (announce an app
    scoring below it), as migration 0014 read a target's own: 90 or more is medium, 40
    or less none (threats only), anything between high. None: not a number."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    try:
        score = float(value)
    except ValueError:
        return None
    if math.isnan(score):
        return None
    return "medium" if score >= 90 else "none" if score <= 40 else "high"


@lru_cache
def get_settings() -> Settings:
    return Settings()
