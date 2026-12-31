"""Who the ai service asks: Claude through Anthropic's API, a model on an Ollama server or
llama.cpp's llama-server (on this machine or your network), or a model behind any
OpenAI-compatible chat API (OpenAI, Gemini, OpenRouter, LM Studio, vLLM).

Each gets the same system prompt and material, no tools, and must answer in the JSON
schema it is given; the answer is checked against it before anything is stored."""

from __future__ import annotations

import datetime
import ipaddress
import json
import logging
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any, Protocol
from urllib.parse import urlsplit

import anthropic

from scentry.config import Settings
from scentry.models import utcnow

log = logging.getLogger(__name__)

PROVIDERS = {"anthropic": "Anthropic", "ollama": "Ollama", "llamacpp": "llama.cpp",
             "openai": "OpenAI-compatible"}  # fmt: skip
DEFAULT_MODEL = {"anthropic": "claude-opus-5-5"}
DEFAULT_URL = {"ollama": "http://host.docker.internal:11434",
               "llamacpp": "http://host.docker.internal:8080",
               "openai": "https://api.openai.com/v1"}  # fmt: skip

# Asked at temperature 0: the same material gets the same answer, so a model of these
# asked again hasn't given a second opinion (suggest counts its answers once).
FIXED = frozenset({"ollama"})

MAX_TOKENS = 16000  # Claude: the answer and its thinking
OUTPUT_ROOM = 8192  # Ollama, llama.cpp: context kept for the answer (and its thinking)
CHARS_PER_TOKEN = 3  # a cautious guess, for code and English: more tokens, not fewer

# Server-side fallback: a request Claude's safety classifiers decline (security material
# can look like attack work) is answered by the model Anthropic picks for that case.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
_FALLBACK_MODELS = ("claude-opus-5", "claude-fable-5", "claude-mythos-5", "claude-sonnet-5-5")


DETAIL_CHARS = 4000  # of an error's detail, for the log


class AiError(Exception):
    """A request that can't be answered: shown on the note, in a line. `detail`: more of
    what happened, for the log (what the server sent back, whole; the model's answer that
    couldn't be used)."""

    def __init__(self, message: str, *, detail: str | None = None):
        super().__init__(message)
        self.detail = detail


class Retry(Exception):
    """Not answered, but worth sending again later: the model couldn't be reached, was
    busy, or is over a quota. `reached`: an API got the request and turned it down, and
    may count it against a quota (Gemini's does), so Scentry counts it too. `until`: not
    before then, as when a daily quota is used up. `detail`: as AiError's."""

    def __init__(self, message: str, *, reached: bool = False,
                 until: datetime.datetime | None = None,
                 detail: str | None = None):  # fmt: skip
        super().__init__(message)
        self.reached, self.until, self.detail = reached, until, detail


class Elsewhere(Exception):
    """Not sent: the model was taken to run on this network, and doesn't."""


@dataclass(slots=True)
class Answer:
    result: dict[str, Any]
    model: str
    input_tokens: int
    output_tokens: int


class Provider(Protocol):
    name: str  # anthropic | ollama | llamacpp | openai
    model: str
    local: bool  # runs on this network (is_local), as far as is known: ask() can find out

    def ask(self, system: str, text: str, schema: dict) -> Answer: ...

    def check(self) -> str | None:
        """What's wrong with the setup, found without spending anything; None if fine."""
        ...


def label(model: str | None, provider: str | None = None) -> str:
    """Who wrote an answer, as the portal names it."""
    if provider == "anthropic" or (model or "").startswith("claude"):
        return "Claude"
    return model or "AI"


def names(models: dict[int, tuple[str | None, str | None]]) -> dict[int, str]:
    """What the portal calls each of several models, by slot, from (model, provider):
    label(), or the model's own name where two would be called the same ("Claude")."""
    short = {n: label(model, provider) for n, (model, provider) in models.items()}
    twice = {s for s in short.values() if list(short.values()).count(s) > 1}
    return {n: (models[n][0] or s) if s in twice else s for n, s in short.items()}


SLOTS = (1, 2, 3)  # the models that can be set up at once: SCENTRY_AI_*, _AI_2_*, _AI_3_*


@dataclass(frozen=True, slots=True)
class Slot:
    """One model's settings, as the environment gives them."""

    n: int
    provider: str  # "" when unused
    model: str
    base_url: str
    key: str
    key_var: str  # the variable the key came from, for messages about it
    daily_limit: int
    effort: str = ""  # openai: the reasoning_effort to ask for; "" sends none

    def var(self, name: str) -> str:
        """A setting's environment variable, as messages name it."""
        return f"SCENTRY_AI_{name}" if self.n == 1 else f"SCENTRY_AI_{self.n}_{name}"

    @classmethod
    def of(cls, settings: Settings, n: int = 1) -> Slot:
        if n == 1:
            provider, model, url = settings.ai_provider, settings.ai_model, settings.ai_base_url
            limit, keys = settings.ai_daily_limit, [(settings.ai_api_key, "SCENTRY_AI_API_KEY")]
        else:
            provider, model, url, limit, key = (getattr(settings, f"ai_{n}_{name}") for name in
                                                ("provider", "model", "base_url",
                                                 "daily_limit", "api_key"))  # fmt: skip
            keys = [(key, f"SCENTRY_AI_{n}_API_KEY")]
        if provider == "anthropic":
            # The first model's key was SCENTRY_ANTHROPIC_API_KEY before there were others;
            # another Claude model takes its own key, else that one.
            claude = (settings.anthropic_api_key, "SCENTRY_ANTHROPIC_API_KEY")
            keys = [claude, *keys] if n == 1 else [*keys, claude]
        key, key_var = next(((k.strip(), v) for k, v in keys if k.strip()), ("", keys[0][1]))
        effort = (settings.ai_reasoning_effort if n == 1
                  else getattr(settings, f"ai_{n}_reasoning_effort"))  # fmt: skip
        return cls(n, provider, model.strip(), url.strip(), key, key_var, limit, effort)


_LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".home.arpa", ".localhost", ".localdomain")


def in_cloud(model: str) -> bool:
    """Whether a model's name says Ollama runs it in its cloud: its tag is "cloud", or ends
    in "-cloud" (gpt-oss:120b-cloud)."""
    name, _, tag = model.lower().rpartition(":")
    return bool(name) and (tag == "cloud" or tag.endswith("-cloud"))


def said_local(settings: Settings, n: int = 1) -> bool | None:
    """A slot's SCENTRY_AI_LOCAL; None when it isn't set."""
    return settings.ai_local if n == 1 else getattr(settings, f"ai_{n}_local")


def is_local(settings: Settings, n: int = 1) -> bool:
    """Whether a slot's model runs on this machine or network: its SCENTRY_AI_LOCAL, else
    its address, which is a loopback or private one, a name without dots (a container's,
    host.docker.internal's sort) or under .local, .lan, .internal or .home.arpa. Claude
    never is, nor a model named as one Ollama runs in its cloud (Ollama on this machine
    passes its requests on). A public name can be pointed at a LAN, but isn't taken as one
    unasked."""
    said = said_local(settings, n)
    s = Slot.of(settings, n)
    if s.provider == "anthropic" or not s.provider:
        return False
    if s.provider == "ollama" and in_cloud(s.model):
        return False
    if said is not None:
        return said
    if in_cloud(s.model):  # Ollama's too, through its OpenAI-compatible API
        return False
    host = (urlsplit(s.base_url or DEFAULT_URL.get(s.provider, "")).hostname or "").lower()
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host == "host.docker.internal" or host.endswith(_LOCAL_SUFFIXES)
    return ip.is_private or ip.is_loopback or ip.is_link_local


def make(settings: Settings, n: int = 1, *, client=None,
         http=None) -> tuple[Provider | None, str]:  # fmt: skip
    """The provider a slot of the settings chooses, or None and why it is off."""
    provider, off = _make(settings, n, client, http)
    if provider is not None:
        provider.local = is_local(settings, n)
    return provider, off


def _make(settings: Settings, n: int, client, http) -> tuple[Provider | None, str]:
    s = Slot.of(settings, n)
    kind = s.provider
    if not kind:
        return None, f"no {s.var('PROVIDER')}"
    model = s.model or DEFAULT_MODEL.get(kind, "")
    url = (s.base_url or DEFAULT_URL.get(kind, "")).rstrip("/")
    if kind == "anthropic":
        if not s.key:
            return None, f"no {s.key_var}"
        client = client or anthropic.Anthropic(api_key=s.key, timeout=float(settings.ai_timeout))
        return Claude(client, model, s.key_var), ""
    if not model and kind != "llamacpp":  # llama-server names the model it serves
        return None, f"{s.var('PROVIDER')}={kind} needs {s.var('MODEL')}"
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None, f"{s.var('BASE_URL')} isn't an http(s) address"
    http = http or Http(settings.ai_timeout)
    if kind == "ollama":
        return Ollama(url, model, settings.ai_context, http), ""
    if kind == "llamacpp":
        return LlamaCpp(url, model, s.key, http, s.key_var, s.var("MODEL")), ""
    return OpenAICompatible(url, model, s.key, http, s.key_var, s.effort), ""


# --- answers ----------------------------------------------------------------------------


# What the prompts ask to leave empty when there is nothing to say (prompts.py). A model
# that isn't held to the schema leaves it out instead, or writes null: that is empty too.
MAY_BE_EMPTY = frozenset({"noise", "scanner", "rule", "files", "quote"})


def _fitted(value: Any, schema: dict, at: str = "") -> Any:
    """`value` with the fields the schema has, and no others. ValueError, saying what is
    wrong and where (in the schema's words, none of the model's), when it doesn't fit."""
    what = at or "the answer"
    if schema["type"] == "object":
        if not isinstance(value, dict):
            raise ValueError(f"{what} isn't an object")
        value = value | {k: [] if s["type"] == "array" else ""
                         for k, s in schema["properties"].items()
                         if k in MAY_BE_EMPTY and value.get(k) is None}  # fmt: skip
        if missing := [k for k in schema["properties"] if k not in value]:
            raise ValueError(f"{what} has no {', '.join(missing)}")
        return {k: _fitted(value[k], s, f"{at}.{k}" if at else k)
                for k, s in schema["properties"].items()}  # fmt: skip
    if schema["type"] == "array":
        if not isinstance(value, list):
            raise ValueError(f"{what} isn't a list")
        return [_fitted(v, schema["items"], f"{at}[{i}]") for i, v in enumerate(value)]
    if not isinstance(value, str):
        raise ValueError(f"{what} isn't text")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{what} isn't one of {', '.join(schema['enum'])}")
    return value


_FENCED = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.DOTALL)


def _pieces(text: str) -> dict[str, Any] | None:
    """One answer from objects written one after another, each with different fields:
    DeepSeek, asked for a JSON object, has put each field of it in an object of its own,
    one to a line. None when the text is anything else."""
    decoder, merged, at = json.JSONDecoder(), {}, 0
    while (at := len(text) - len(text[at:].lstrip())) < len(text):
        part, at = decoder.raw_decode(text, at)
        if not isinstance(part, dict) or merged.keys() & part.keys():
            return None
        merged |= part
    return merged


def parse(text: str, schema: dict) -> dict[str, Any]:
    """The answer, if it is the JSON asked for. (Models that don't constrain their output
    sometimes wrap it in a Markdown code fence, split its fields over several objects, add
    one of their own, as DeepSeek did an empty "priorities_note", or leave out one that
    was to be empty: that much is forgiven, and what wasn't asked for is left out.)"""
    answer = text
    if m := _FENCED.match(text or ""):
        text = m[1]
    try:
        result = json.loads(text)
    except ValueError as e:
        try:
            result = _pieces(text) if getattr(e, "msg", "") == "Extra data" else None
        except ValueError:
            result = None
        if result is None:
            raise AiError("The answer wasn't in the expected form.",
                          detail=_wrote(answer, f"Not JSON: {e}")) from e  # fmt: skip
    try:
        result = _fitted(result, schema)
    except ValueError as e:
        raise AiError("The answer wasn't in the expected form.",
                      detail=_wrote(answer, f"Not what was asked for: {e}")) from e  # fmt: skip
    for key in ("priorities", "noise"):
        if key in result:
            result[key] = result[key][:5]
    return _tidy(result)


def _tidy(value: Any) -> Any:
    """A model's text without a closing brace left over from the JSON around it: Claude
    has ended its advice "...keep the rest visible.}" (a "}" no "{" in the text opens)."""
    if isinstance(value, dict):
        return {k: _tidy(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_tidy(v) for v in value]
    if isinstance(value, str):
        text = value.rstrip()
        while text.endswith("}") and text.count("}") > text.count("{"):
            text = text[:-1].rstrip()
        return text if text != value.rstrip() else value
    return value


def _cut(text: object, limit: int = 300) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[:limit] + "…"


def _long(text: str, limit: int = DETAIL_CHARS) -> str:
    """Text for the log: whole, or its start and its end."""
    if len(text) <= limit:
        return text
    head = limit // 2
    return f"{text[:head]}\n…\n{text[-(limit - head):]}"


def _wrote(text: str | None, why: str = "") -> str:
    """An answer that couldn't be used, for the log."""
    text = text or ""
    return _long(f"{why}{'. ' if why else ''}Its answer ({len(text)} characters):\n{text}")


# --- Claude, through Anthropic's API ---------------------------------------------------


class Claude:
    name = "anthropic"
    local = False

    def __init__(self, client, model: str, key_var: str = "SCENTRY_ANTHROPIC_API_KEY"):
        self.client, self.model, self.key_var = client, model, key_var

    def check(self) -> str | None:
        return None  # a wrong key shows on the first request

    def ask(self, system: str, text: str, schema: dict) -> Answer:
        extra: dict[str, Any] = {}
        if self.model.startswith(_FALLBACK_MODELS):
            extra = {"betas": [FALLBACK_BETA], "fallbacks": "default"}
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=system,
                messages=[{"role": "user", "content": text}],
                output_config={"effort": "medium",
                               "format": {"type": "json_schema", "schema": schema}},  # fmt: skip
                **extra,
            )
        except (anthropic.RateLimitError, anthropic.InternalServerError) as e:
            raise Retry(_api_message(e), reached=True, detail=_api_detail(e)) from e
        except anthropic.APIConnectionError as e:
            raise Retry(_api_message(e), detail=_api_detail(e)) from e
        except anthropic.AuthenticationError as e:
            raise AiError(f"Anthropic refused the API key ({self.key_var}).",
                          detail=_api_detail(e)) from e  # fmt: skip
        except anthropic.APIStatusError as e:
            if e.status_code >= 500:
                raise Retry(_api_message(e), reached=True, detail=_api_detail(e)) from e
            raise AiError(_api_message(e), detail=_api_detail(e)) from e

        text_out = next((b.text for b in response.content if b.type == "text"), "")
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            category = getattr(details, "category", None)
            raise AiError("Claude declined to answer" + (f" ({category})" if category else "")
                          + ".", detail=_long(f"{details!r}") if details else None)  # fmt: skip
        if response.stop_reason == "max_tokens":
            raise AiError("The answer was cut off.",
                          detail=_wrote(text_out, f"It reached {MAX_TOKENS} tokens"))  # fmt: skip
        usage = response.usage
        return Answer(parse(text_out, schema), response.model, usage.input_tokens or 0,
                      usage.output_tokens or 0)  # fmt: skip


def _api_message(e: anthropic.APIError) -> str:
    status = getattr(e, "status_code", None)
    body = getattr(e, "body", None)
    message = body.get("error", {}).get("message") if isinstance(body, dict) else None
    text = message or e.__class__.__name__
    return _cut(f"{text} (HTTP {status})" if status else text)


def _api_detail(e: anthropic.APIError) -> str:
    """What Anthropic's API sent back, whole, and its request id (which its support asks
    for); for a connection that failed, why."""
    status, request = getattr(e, "status_code", None), getattr(e, "request_id", None)
    head = ", ".join(([f"HTTP {status}"] if status else [])
                     + ([f"request id {request}"] if request else []))  # fmt: skip
    body = getattr(e, "body", None)
    said = json.dumps(body, indent=2) if body is not None else \
        f"{e.__class__.__name__}: {e}" + (f" ({e.__cause__!r})" if e.__cause__ else "")
    return _long(f"{head}: {said}" if head else said)


# --- plain HTTP, for Ollama, llama.cpp and OpenAI-compatible servers -------------------


@dataclass(slots=True)
class Reply:
    status: int
    data: Any  # the JSON body, or None
    text: str = ""  # the body, when it isn't JSON (an error page), for the log


def _said(reply: Reply) -> str | None:
    """What a server sent back with an error, whole, for the log."""
    if reply.data is not None:
        return _long(f"HTTP {reply.status}: {json.dumps(reply.data, indent=2)}")
    return _long(f"HTTP {reply.status}: {reply.text}") if reply.text.strip() else None


def _host(url: str) -> str:
    """A server's host and port, without any user name and password."""
    return urlsplit(url).netloc.rpartition("@")[2]


def _where(method: str, url: str) -> str:
    """A request, for the log: without any user name and password in its address."""
    parts = urlsplit(url)
    return f"{method} {parts.scheme}://{_host(url)}{parts.path}"


class Http:
    """One JSON request at a time, with the standard library. Unreachable -> Retry; no
    answer in time -> AiError (sending it again would only wait as long again).

    With stream=True, a chat completion the server streams is put together (_streamed),
    and the timeout counts the time the model writes nothing, not the whole answer's."""

    def __init__(self, timeout: int):
        self.timeout = timeout

    def __call__(self, method: str, url: str, body: dict | None = None,
                 headers: dict[str, str] | None = None, timeout: int | None = None,
                 stream: bool = False) -> Reply:  # fmt: skip
        data = json.dumps(body).encode() if body is not None else None
        # make() allows http(s) addresses only.
        req = urllib.request.Request(url, data=data, method=method,  # noqa: S310
                                     headers={"Content-Type": "application/json",
                                              **(headers or {})})  # fmt: skip
        wait = self.timeout if timeout is None else timeout
        sent = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=wait) as res:  # noqa: S310
                if stream and res.headers.get_content_type() == "text/event-stream":
                    return _streamed(res, wait, sent)
                return Reply(res.status, _json(res.read()))
        except urllib.error.HTTPError as e:
            raw = e.read()
            data = _json(raw)
            text = raw[:DETAIL_CHARS].decode("utf-8", "replace") if data is None else ""
            return Reply(e.code, data, text)
        except TimeoutError as e:
            said = f"The model wrote nothing for {wait} s" if stream else \
                f"No answer within {wait} s"  # fmt: skip
            more = f"\n{e}" if isinstance(e, Stalled) else ""
            raise AiError(f"{said} (SCENTRY_AI_TIMEOUT).",
                          detail=f"{_where(method, url)}{more}") from e  # fmt: skip
        except urllib.error.URLError as e:
            host, why = _host(url), f"{_where(method, url)}: {e.reason!r}"
            if isinstance(e.reason, TimeoutError):
                raise Retry(f"{host} didn't respond", detail=why) from e
            raise Retry(f"Can't reach {host}: {_cut(e.reason, 200)}", detail=why) from e
        except (OSError, HTTPException) as e:  # a connection dropped mid-answer
            raise Retry(f"{_host(url)}: {_cut(e, 200)}",
                        detail=f"{_where(method, url)}: {e!r}") from e  # fmt: skip


class Stalled(TimeoutError):
    """A streamed answer the model stopped writing: what came before, for the log."""


def _streamed(lines: Iterable[bytes], wait: float, since: float,
              clock: Callable[[], float] = time.monotonic) -> Reply:  # fmt: skip
    """A chat completion streamed as server-sent events ("data: {chunk}" lines, then
    "data: [DONE]"), put together as the one it would have sent whole. Each piece of the
    answer, or of the model's thinking, restarts the clock (from `since`, when the request
    was sent); what else the server sends doesn't, as llama-server's pings every 30 s, so
    a model that stops writing is given up after `wait` seconds (Stalled)."""
    whole: dict[str, Any] = {}
    content: list[str] = []
    refusal: list[str] = []
    finish, sent, thought = None, since, 0
    try:
        for raw in lines:
            line, wrote = raw.strip(), False
            data = line[5:].strip() if line.startswith(b"data:") else b""
            if data == b"[DONE]":
                break
            chunk = _json(data) if data else None
            if isinstance(chunk, dict) and chunk.get("error"):
                code = chunk["error"].get("code") if isinstance(chunk["error"], dict) else None
                ok = isinstance(code, int) and not isinstance(code, bool) and code >= 400
                return Reply(code if ok else 500, chunk)  # failed on the way
            if isinstance(chunk, dict):
                whole.update({k: chunk[k] for k in ("model", "usage") if chunk.get(k)})
                for choice in chunk.get("choices") or ():
                    if not isinstance(choice, dict):
                        continue
                    finish = choice.get("finish_reason") or finish
                    delta = d if isinstance(d := choice.get("delta"), dict) else {}
                    for key, into in (("content", content), ("refusal", refusal),
                                      ("reasoning_content", None)):  # fmt: skip
                        if isinstance(piece := delta.get(key), str) and piece:
                            wrote = True
                            if into is None:  # the thinking isn't kept
                                thought += 1
                            else:
                                into.append(piece)
            now = clock()
            if wrote:
                since = now
            elif now - since > wait:
                raise TimeoutError
        else:
            if finish is None:
                raise ConnectionError("the answer stopped before it was finished")
    except TimeoutError as e:
        if not (thought or content):
            raise Stalled("Nothing of an answer came: the server may have been busy with "
                          "other requests, or still reading the material.") from e
        written = "".join(content)
        raise Stalled(f"It wrote {_plural(thought, 'piece')} of thinking and "
                      f"{len(written)} characters of its answer, the last "
                      f"{since - sent:.0f} s after the request was sent, then nothing."
                      + (f" Its answer so far:\n{_long(written)}" if written else "")) from e
    return Reply(200, {**whole, "choices": [{"finish_reason": finish, "message": {
        "content": "".join(content), "refusal": "".join(refusal) or None}}]})  # fmt: skip


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return None


_QUOTA_LINE = "Quota exceeded for metric:"  # in Gemini's message, after two links


def _error_text(data: Any) -> str:
    """The message in an error body: Ollama's {"error": "..."}, OpenAI's {"error":
    {"message": "..."}}, or Gemini's, which is OpenAI's in a list."""
    if isinstance(data, list) and data:
        data = data[0]
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            err = err.get("message")
        if isinstance(err, str) and (at := err.find(_QUOTA_LINE)) > 0:
            err = err[at:]  # the part that names the quota, which the cut would lose
        if err:
            return _cut(err)
    return ""


def _quota(data: Any) -> tuple[str, bool] | None:
    """The quota a 429 from Google's API says is used up, from the details it sends with
    it (Gemini's: "GenerateRequestsPerDayPerProjectPerModel-FreeTier, limit 20"), and
    whether it is a daily one; None without them."""
    if isinstance(data, list) and data:
        data = data[0]
    err = data.get("error") if isinstance(data, dict) else None
    details = err.get("details") if isinstance(err, dict) else None
    found = []
    for d in details if isinstance(details, list) else ():
        if isinstance(d, dict) and str(d.get("@type", "")).endswith("QuotaFailure"):
            for v in d.get("violations") or ():
                if isinstance(v, dict) and isinstance(q := v.get("quotaId"), str) and q:
                    value = v.get("quotaValue")
                    found.append((_cut(f"{q}, limit {value}" if value else q, 200),
                                  "PerDay" in q))  # fmt: skip
    return max(found, key=lambda f: f[1], default=None)  # a daily one, if any


# Google's daily quotas start afresh at midnight in California. US daylight time (since
# 2007) runs from 2am on the second Sunday of March to 2am on the first Sunday of
# November: 10:00 and 09:00 UTC.
PACIFIC = datetime.timedelta(hours=8)
HOUR = datetime.timedelta(hours=1)
QUOTA_SLACK = datetime.timedelta(minutes=5)  # past the reset, to be sure


def _daylight(year: int) -> tuple[datetime.date, datetime.date]:
    march, november = datetime.date(year, 3, 8), datetime.date(year, 11, 1)
    return (march + datetime.timedelta(days=(6 - march.weekday()) % 7),
            november + datetime.timedelta(days=(6 - november.weekday()) % 7))  # fmt: skip


def google_day_end(now: datetime.datetime) -> datetime.datetime:
    """When the day's quota at Google is renewed, after `now` (naive UTC, like the
    result): the next midnight in California, and a few minutes."""
    start, end = _daylight(now.year)
    summer = (datetime.datetime.combine(start, datetime.time(10)) <= now
              < datetime.datetime.combine(end, datetime.time(9)))  # fmt: skip
    day = (now - PACIFIC + (HOUR if summer else datetime.timedelta())).date()
    day += datetime.timedelta(days=1)
    start, end = _daylight(day.year)
    offset = PACIFIC - HOUR if start < day <= end else PACIFIC  # that midnight's
    return datetime.datetime.combine(day, datetime.time()) + offset + QUOTA_SLACK


# --- Ollama -----------------------------------------------------------------------------


class Ollama:
    """Ollama's own chat API, not its OpenAI-compatible one: only this one takes the
    context size (num_ctx) and can be told to refuse a prompt that doesn't fit rather than
    silently cut it."""

    name = "ollama"

    def __init__(self, url: str, model: str, context: int, http: Callable[..., Reply],
                 local: bool = False):  # fmt: skip
        self.url, self.model, self.context, self.http = url, model, context, http
        self.local = local

    def check(self) -> str | None:
        try:
            reply = self.http("GET", f"{self.url}/api/tags", timeout=10)
        except (Retry, AiError) as e:
            return str(e)
        if reply.status != 200:
            return f"{self.url} doesn't look like Ollama (HTTP {reply.status})"
        models = reply.data.get("models") if isinstance(reply.data, dict) else None
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        listed = next((m for m in models or () if isinstance(m, dict)
                       and str(m.get("name")).lower() == wanted.lower()), None)  # fmt: skip
        if listed is None:
            return f"Ollama has no model {self.model}: pull it with `ollama pull {self.model}`"
        if listed.get("remote_host"):
            self.local = False
        return None

    def _remote(self) -> str | None:
        """The server Ollama passes this model's requests on to, its cloud's say; None when
        it runs it itself. Asked of Ollama, as the name needn't tell: a copy of a cloud
        model, or a model made from one, can be called anything."""
        try:
            reply = self.http("POST", f"{self.url}/api/show", {"model": self.model}, timeout=10)
        except AiError as e:  # no answer in time: the material isn't sent either
            raise Retry(str(e), detail=e.detail) from e
        host = reply.data.get("remote_host") if isinstance(reply.data, dict) else None
        return host if isinstance(host, str) and host else None

    def ask(self, system: str, text: str, schema: dict) -> Answer:
        guess = (len(system) + len(text)) // CHARS_PER_TOKEN
        if guess + OUTPUT_ROOM > self.context:
            raise AiError(f"Too much to send: about {guess} tokens, and the model's context "
                          f"is {self.context} (SCENTRY_AI_CONTEXT).")  # fmt: skip
        if self.local and (host := self._remote()):  # before any of the material is sent
            self.local = False
            raise Elsewhere(_cut(host, 100))
        reply = self.http("POST", f"{self.url}/api/chat", {
            "model": self.model,
            "stream": False,
            "format": schema,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": text}],
            # Refuse what doesn't fit instead of quietly dropping part of the material.
            "truncate": False,
            "shift": False,
            "options": {"num_ctx": self.context, "temperature": 0},  # hence FIXED
        })  # fmt: skip
        data = reply.data if isinstance(reply.data, dict) else {}
        said = _said(reply) if reply.status != 200 else None
        if reply.status == 404:
            raise AiError(f"Ollama has no model {self.model}: pull it with "
                          f"`ollama pull {self.model}`.", detail=said)  # fmt: skip
        if reply.status == 400:
            raise AiError(f"Ollama: {_error_text(data) or 'bad request'} (SCENTRY_AI_CONTEXT "
                          "sets the context size).", detail=said)  # fmt: skip
        if reply.status == 503:
            raise Retry("Ollama is busy", detail=said)
        if reply.status != 200:
            raise AiError(f"Ollama: {_error_text(data) or f'HTTP {reply.status}'}", detail=said)
        content = (data.get("message") or {}).get("content", "")
        if data.get("done_reason") == "length":
            raise AiError("The answer was cut off: the model ran out of context "
                          "(SCENTRY_AI_CONTEXT).", detail=_wrote(content))  # fmt: skip
        return Answer(parse(content, schema), data.get("model") or self.model,
                      data.get("prompt_eval_count") or 0, data.get("eval_count") or 0)  # fmt: skip


# --- OpenAI-compatible chat completions -------------------------------------------------


# Servers that turned down a JSON schema as the answer's format (DeepSeek's), for as long
# as this process runs: they are asked for a JSON object instead, with the schema in the
# prompt. The answer is checked against the schema either way (parse).
NO_SCHEMA_FORMAT: set[str] = set()


class OpenAICompatible:
    name = "openai"
    local = False  # make() says
    counted = True  # a request it turns down counts: a hosted API may count it too
    stream = False  # a hosted API answers in good time

    def __init__(self, url: str, model: str, key: str, http: Callable[..., Reply],
                 key_var: str = "SCENTRY_AI_API_KEY", effort: str = ""):  # fmt: skip
        self.url, self.model, self.http, self.key_var = url, model, http, key_var
        self.effort = effort
        self.headers = {"Authorization": f"Bearer {key}"} if key else {}

    def check(self) -> str | None:
        try:
            reply = self.http("GET", f"{self.url}/models", headers=self.headers, timeout=10)
        except (Retry, AiError) as e:
            return str(e)
        if reply.status in (401, 403):
            return f"The server refused the API key ({self.key_var})"
        listed = reply.data.get("data") if isinstance(reply.data, dict) else None
        if reply.status == 200 and isinstance(listed, list):
            # Gemini names them as its own API does: "models/gemini-3.8-flash".
            ids = {i.removeprefix("models/") for m in listed
                   if isinstance(m, dict) and isinstance(i := m.get("id"), str)}  # fmt: skip
            if ids and self.model.removeprefix("models/") not in ids:
                return f"The server doesn't list a model {self.model}"
        return None  # not every server lists its models: the first request will tell

    def ask(self, system: str, text: str, schema: dict) -> Answer:
        if self.url not in NO_SCHEMA_FORMAT:
            reply = self._post(system, text, {"type": "json_schema", "json_schema": {
                "name": "answer", "strict": True, "schema": schema}})  # fmt: skip
            if not _no_schema_format(reply):
                return self._answer(reply, schema)
            NO_SCHEMA_FORMAT.add(self.url)
            log.info("%s doesn't take a JSON schema as the answer's format: asking it for "
                     "a JSON object instead", self.url)  # fmt: skip
        system += ("\n\nAnswer with one JSON object, and nothing else, that follows the JSON "
                   "schema below. Write every field it has and no other: one to be left "
                   'empty is written too, as "" or [].\n'
                   f"{json.dumps(schema, separators=(',', ':'))}")
        return self._answer(self._post(system, text, {"type": "json_object"}), schema)

    def _post(self, system: str, text: str, answer_format: dict) -> Reply:
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": text}],
            "response_format": answer_format,
        }  # fmt: skip
        if self.effort:
            body["reasoning_effort"] = self.effort
        if self.stream:
            body |= {"stream": True, "stream_options": {"include_usage": True}}
        return self.http("POST", f"{self.url}/chat/completions", body, headers=self.headers,
                         stream=self.stream)  # fmt: skip

    def _answer(self, reply: Reply, schema: dict) -> Answer:
        data = reply.data if isinstance(reply.data, dict) else {}
        said = _error_text(reply.data)
        why = f"{said} (HTTP {reply.status})" if said else f"HTTP {reply.status}"
        detail = _said(reply) if reply.status != 200 else None
        if reply.status in (401, 403):
            raise AiError(f"The server refused the API key ({self.key_var}).", detail=detail)
        if reply.status == 429 and (quota := _quota(reply.data)):
            name, daily = quota
            # Asked again every so often, a daily quota would only be refused (and
            # counted) again until it is renewed.
            raise Retry(f"Quota used up: {name} (HTTP 429)", reached=self.counted,
                        until=google_day_end(utcnow()) if daily else None,
                        detail=detail)  # fmt: skip
        if reply.status == 429 or reply.status >= 500:
            raise Retry(why, reached=self.counted, detail=detail)
        if reply.status != 200:
            raise AiError(why, detail=detail)
        choice = (data.get("choices") or [{}])[0]
        message = choice.get("message") or {}
        if message.get("refusal") or choice.get("finish_reason") == "content_filter":
            raise AiError(f"{self.model} declined to answer.",
                          detail=_long(str(message.get("refusal") or "content_filter")))
        if choice.get("finish_reason") == "length":
            raise AiError("The answer was cut off.", detail=_wrote(message.get("content")))
        usage = data.get("usage") or {}
        result = parse(message.get("content") or "", schema)
        return Answer(result, data.get("model") or self.model, usage.get("prompt_tokens") or 0,
                      usage.get("completion_tokens") or 0)  # fmt: skip


def _no_schema_format(reply: Reply) -> bool:
    """Whether a server turned a request down for its JSON-schema answer format."""
    if reply.status not in (400, 422):
        return False
    said = (_error_text(reply.data) or reply.text or "").lower()
    # DeepSeek: "This response_format type is unavailable now".
    return "json_schema" in said or "response_format" in said


# --- llama.cpp's server -----------------------------------------------------------------

LLAMACPP_CONTEXT = 32768  # a request given less, and long scan reviews won't fit


class LlamaCpp(OpenAICompatible):
    """llama.cpp's llama-server: its OpenAI-compatible chat API, and its own endpoints for
    what that API can't say. /health tells a model still loading from a wrong address;
    /props gives the context a request gets (-c, shared among the server's slots), so that
    material that doesn't fit is refused here, counted by the model's own tokenizer, never
    cut; and /v1/models names the model, so none needs setting. Sampling (--temp, --top-k,
    --min-p...) is left to the options llama-server is started with.

    Its answers are streamed: a thinking model on a slow machine can take longer than
    SCENTRY_AI_TIMEOUT to finish one, so the timeout counts the time it writes nothing."""

    name = "llamacpp"
    counted = False  # your own server keeps no quota
    stream = True

    def __init__(self, url: str, model: str, key: str, http: Callable[..., Reply],
                 key_var: str = "SCENTRY_AI_API_KEY",
                 model_var: str = "SCENTRY_AI_MODEL"):  # fmt: skip
        self.root, self.model_var = url.removesuffix("/v1"), model_var
        super().__init__(f"{self.root}/v1", model, key, http, key_var)

    def check(self) -> str | None:
        try:
            health = self.http("GET", f"{self.root}/health", headers=self.headers, timeout=10)
            if health.status == 503:
                return None  # still loading its model: requests wait for it
            if health.status in (401, 403):
                return f"The server refused the API key ({self.key_var})"
            if health.status != 200:
                return f"{self.root} doesn't look like llama-server (HTTP {health.status})"
            problem, context = self._name(), self._context()
        except (Retry, AiError) as e:
            return str(e)
        if problem:
            return problem
        if context and context < LLAMACPP_CONTEXT:
            return (f"llama-server gives a request {context} tokens of context, too few for a "
                    f"long scan review: start it with a bigger -c (with several slots, -np, "
                    f"each may get only a share)")  # fmt: skip
        return None

    def ask(self, system: str, text: str, schema: dict) -> Answer:
        if not self.model and (problem := self._name()):
            raise AiError(f"{problem}.")
        if context := self._context():
            need = (len(system) + len(text)) // CHARS_PER_TOKEN  # cautious: more, not fewer
            if need + OUTPUT_ROOM > context:
                need = self._count(f"{system}\n\n{text}") or need
            if need + OUTPUT_ROOM > context:
                raise AiError(f"Too much to send: {need} tokens, and llama-server gives a "
                              f"request {context}, {OUTPUT_ROOM} of them kept for the answer "
                              f"(its -c option sets that).")  # fmt: skip
        return super().ask(system, text, schema)

    def _answer(self, reply: Reply, schema: dict) -> Answer:
        said = _error_text(reply.data)
        if reply.status == 400 and "context" in said.lower():
            raise AiError(f"llama-server: {said} (its -c option sets the context size).",
                          detail=_said(reply))  # fmt: skip
        if reply.status == 503 and "loading" in said.lower():
            raise Retry("llama-server is loading its model")
        return super()._answer(reply, schema)

    def _name(self) -> str | None:
        """With no model named, take the one llama-server serves: its --alias, else its
        file's name. What's wrong, if it serves several and none is named (its router mode),
        or not the one named."""
        reply = self.http("GET", f"{self.url}/models", headers=self.headers, timeout=10)
        listed = reply.data.get("data") if isinstance(reply.data, dict) else None
        if reply.status != 200 or not isinstance(listed, list):
            return None  # loading, perhaps: the request will say
        ids = [i for m in listed
               if isinstance(m, dict) and isinstance(i := m.get("id"), str) and i]  # fmt: skip
        if not self.model and len(ids) > 1:
            return f"llama-server serves several models: name one with {self.model_var}"
        if not self.model and ids:
            self.model = ids[0].replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".gguf")
        elif len(ids) > 1 and self.model not in ids:
            return f"llama-server doesn't serve a model {self.model}"
        return None  # a server with one model answers whatever name it's asked by

    def _context(self) -> int | None:
        """The context a request gets (tokens), or None where the server doesn't say (as in
        its router mode, where it depends on the model)."""
        reply = self.http("GET", f"{self.root}/props", headers=self.headers, timeout=10)
        if reply.status == 503:
            raise Retry("llama-server is loading its model")
        props = reply.data if reply.status == 200 and isinstance(reply.data, dict) else {}
        defaults = props.get("default_generation_settings")
        n = defaults.get("n_ctx") if isinstance(defaults, dict) else None
        return n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else None

    def _count(self, text: str) -> int | None:
        """How many tokens the model's own tokenizer makes of the text."""
        reply = self.http("POST", f"{self.root}/tokenize", {"content": text},
                          headers=self.headers, timeout=60)  # fmt: skip
        data = reply.data if reply.status == 200 and isinstance(reply.data, dict) else {}
        tokens = data.get("tokens")
        return len(tokens) if isinstance(tokens, list) else None
