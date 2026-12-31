"""Who answers AI explanations: Claude, Ollama, llama.cpp, or an OpenAI-compatible server.
Faked here; test_ollama_for_real asks a real Ollama when SCENTRY_TEST_OLLAMA names one."""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from scentry import ai, ai_providers, db
from scentry.ai_providers import (
    QUOTA_SLACK,
    AiError,
    Http,
    LlamaCpp,
    Ollama,
    OpenAICompatible,
    Reply,
    Retry,  # fmt: skip
)
from scentry.config import Settings
from scentry.models import Finding, Scan, Target, utcnow
from scentry.prompts import DEFAULTS

ANSWER = {"summary": "User input reaches a shell.", "real": "likely",
          "reason": "It goes to os.system.", "fix": "Use a list.",
          "quote": "os.system(cmd)"}  # fmt: skip


def settings(**kw):
    return Settings(_env_file=None, database_url="sqlite://", admin_password="pw", **kw)


class FakeHttp:
    """Stands in for Http: records each request, answers from a queue of Replies."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def __call__(self, method, url, body=None, headers=None, timeout=None, stream=False):
        self.calls.append({"method": method, "url": url, "body": body, "headers": headers,
                           "stream": stream})  # fmt: skip
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def ollama_ok(content, **extra):
    return Reply(200, {"model": "qwen3:4b", "done_reason": "stop", "message": {
        "role": "assistant", "content": content}, "prompt_eval_count": 900,
        "eval_count": 80, **extra})  # fmt: skip


def openai_ok(content, finish="stop", **message):
    return Reply(200, {"model": "gpt-x", "usage": {"prompt_tokens": 700, "completion_tokens": 60},
                       "choices": [{"finish_reason": finish,
                                    "message": {"content": content, **message}}]})  # fmt: skip


def test_which_provider_the_settings_choose():
    p, off = ai_providers.make(settings())
    assert p is None and "ANTHROPIC_API_KEY" in off
    p, _ = ai_providers.make(settings(anthropic_api_key="sk-x"))
    assert (p.name, p.model) == ("anthropic", "claude-opus-5-5")

    p, off = ai_providers.make(settings(ai_provider="ollama"))
    assert p is None and "SCENTRY_AI_MODEL" in off  # no default model for Ollama
    p, _ = ai_providers.make(settings(ai_provider="ollama", ai_model="qwen3:4b"))
    assert (p.name, p.url, p.context) == ("ollama", "http://host.docker.internal:11434", 32768)
    p, _ = ai_providers.make(settings(ai_provider="openai", ai_model="gpt-x",
                                      ai_base_url="http://lmstudio.lan:1234/v1/"))  # fmt: skip
    assert (p.name, p.url, p.headers) == ("openai", "http://lmstudio.lan:1234/v1", {})
    p, _ = ai_providers.make(settings(ai_provider="openai", ai_model="gpt-x", ai_api_key="k"))
    assert p.url == "https://api.openai.com/v1" and p.headers == {"Authorization": "Bearer k"}
    p, off = ai_providers.make(settings(ai_provider="ollama", ai_model="m",
                                        ai_base_url="file:///etc/passwd"))  # fmt: skip
    assert p is None and "http(s)" in off

    assert ai_providers.label("claude-opus-5-5") == "Claude"
    assert ai_providers.label("qwen3:4b", "ollama") == "qwen3:4b"


def test_more_models_are_set_up_the_same_way():
    """SCENTRY_AI_2_* and SCENTRY_AI_3_* set up more models: unused without a provider,
    each with its own key and limit, and messages name their own variables."""
    p, off = ai_providers.make(settings(anthropic_api_key="sk-x"), 2)
    assert p is None and off == "no SCENTRY_AI_2_PROVIDER"
    p, off = ai_providers.make(settings(ai_2_provider="openai"), 2)
    assert p is None and off == "SCENTRY_AI_2_PROVIDER=openai needs SCENTRY_AI_2_MODEL"
    p, off = ai_providers.make(settings(ai_3_provider="ollama", ai_3_model="m",
                                        ai_3_base_url="ftp://x"), 3)  # fmt: skip
    assert p is None and off == "SCENTRY_AI_3_BASE_URL isn't an http(s) address"

    both = settings(ai_api_key="first", ai_2_provider="openai", ai_2_model="gemini-3.8-flash",
                    ai_2_base_url="https://gemini.example/v1beta/openai", ai_2_api_key="second",
                    ai_2_daily_limit=10)  # fmt: skip
    p, _ = ai_providers.make(both, 2)
    assert (p.model, p.url, p.headers) == ("gemini-3.8-flash",
                                           "https://gemini.example/v1beta/openai",
                                           {"Authorization": "Bearer second"})  # fmt: skip
    assert ai_providers.Slot.of(both, 2).daily_limit == 10
    p.http = lambda *a, **k: Reply(401, None)
    assert p.check() == "The server refused the API key (SCENTRY_AI_2_API_KEY)"

    # Another Claude model takes its own key, else the first one's.
    claude = settings(anthropic_api_key="sk-x", ai_2_provider="anthropic",
                      ai_2_model="claude-haiku-5-5")  # fmt: skip
    assert ai_providers.Slot.of(claude, 2).key_var == "SCENTRY_ANTHROPIC_API_KEY"
    own = ai_providers.Slot.of(claude.model_copy(update={"ai_2_api_key": "sk-y"}), 2)
    assert (own.key, own.key_var) == ("sk-y", "SCENTRY_AI_2_API_KEY")
    p, _ = ai_providers.make(claude, 2, client=object())
    assert (p.name, p.model) == ("anthropic", "claude-haiku-5-5")


def test_what_the_portal_calls_several_models():
    assert ai_providers.names({1: ("claude-opus-5-5", "anthropic"), 2: ("qwen3.5:9b", None),
                               3: ("claude-haiku-5-5", None)}) == {
        1: "claude-opus-5-5", 2: "qwen3.5:9b", 3: "claude-haiku-5-5"}  # both would be Claude
    assert ai_providers.names({1: ("claude-opus-5-5", None), 2: ("gemini-3.8-flash", None)}) \
        == {1: "Claude", 2: "gemini-3.8-flash"}


def test_ollama_asks_with_the_schema_and_refuses_to_cut_the_material():
    http = FakeHttp(ollama_ok('{"summary": "User input reaches a shell.", "real": "likely", '
                              '"reason": "It goes to os.system.", "fix": "Use a list.", '
                              '"quote": "os.system(cmd)"}'))
    p = Ollama("http://o:11434", "qwen3:4b", 32768, http)
    answer = p.ask("system", "text", ai.FINDING_SCHEMA)
    assert (answer.result, answer.model, answer.input_tokens, answer.output_tokens) == (
        ANSWER, "qwen3:4b", 900, 80)  # fmt: skip
    sent = http.calls[0]
    assert sent["url"] == "http://o:11434/api/chat" and sent["body"]["format"] == ai.FINDING_SCHEMA
    assert sent["body"]["truncate"] is False and sent["body"]["shift"] is False
    assert sent["body"]["options"]["num_ctx"] == 32768 and "tools" not in sent["body"]
    assert [m["role"] for m in sent["body"]["messages"]] == ["system", "user"]


def test_ollama_errors():
    def ask(*replies, context=32768, text="text"):
        return Ollama("http://o:11434", "qwen3:4b", context, FakeHttp(*replies)).ask(
            "system", text, ai.FINDING_SCHEMA)  # fmt: skip

    with pytest.raises(AiError, match="ollama pull qwen3:4b"):
        ask(Reply(404, {"error": "model 'qwen3:4b' not found"}))
    with pytest.raises(AiError, match="exceeds the available context.*SCENTRY_AI_CONTEXT"):
        ask(Reply(400, {"error": "request (40000 tokens) exceeds the available context size"}))
    with pytest.raises(AiError, match="cut off"):
        ask(ollama_ok("{", done_reason="length"))
    with pytest.raises(AiError, match="expected form"):
        ask(ollama_ok('{"summary": "only this"}'))
    with pytest.raises(Retry):
        ask(Reply(503, {"error": "server busy"}))
    with pytest.raises(Retry, match="Can't reach"):
        ask(Retry("Can't reach o:11434: refused"))
    # Clearly too much for the context: not sent at all.
    with pytest.raises(AiError, match="Too much to send"):
        ask(context=9000, text="x" * 10_000)


def test_ollama_setup_check():
    tags = Reply(200, {"models": [{"name": "qwen3:4b"}, {"name": "gemma4:latest"}]})
    assert Ollama("http://o", "qwen3:4b", 1, FakeHttp(tags)).check() is None
    assert Ollama("http://o", "gemma4", 1, FakeHttp(tags)).check() is None  # :latest implied
    assert "ollama pull llama9" in Ollama("http://o", "llama9", 1, FakeHttp(tags)).check()
    assert "Can't reach" in Ollama("http://o", "m", 1, FakeHttp(Retry("Can't reach o"))).check()
    not_ollama = Ollama("http://o", "m", 1, FakeHttp(Reply(404, None)))
    assert "doesn't look like Ollama" in not_ollama.check()


def test_a_server_without_schema_formats_is_asked_for_a_json_object(monkeypatch):
    """DeepSeek turns down a JSON schema as the answer's format: it is asked for a JSON
    object instead, with the schema in the prompt, and not offered the schema again."""
    monkeypatch.setattr(ai_providers, "NO_SCHEMA_FORMAT", set())
    no = Reply(400, {"error": {"message": "This response_format type is unavailable now",
                               "type": "invalid_request_error"}})  # fmt: skip
    answer = json.dumps(ANSWER)
    http = FakeHttp(no, openai_ok(answer), openai_ok(answer))
    for _ in range(2):
        p = OpenAICompatible("https://api.deepseek.com/v1", "deepseek-x", "k", http)
        assert p.ask("system", "text", ai.FINDING_SCHEMA).result == ANSWER
    first, second, third = (c["body"] for c in http.calls)
    assert first["response_format"]["type"] == "json_schema"
    assert second["response_format"] == {"type": "json_object"} == third["response_format"]
    assert json.dumps(ai.FINDING_SCHEMA, separators=(",", ":")) in second["messages"][0][
        "content"] and second["messages"][0]["content"].startswith("system")  # fmt: skip
    # Any other refusal is an error, as before.
    with pytest.raises(AiError, match="bad model"):
        OpenAICompatible("http://lm/v1", "x", "", FakeHttp(Reply(400, {"error": {
            "message": "bad model"}}))).ask("s", "t", ai.FINDING_SCHEMA)  # fmt: skip


def test_openai_compatible():
    fenced = '```json\n{"summary": "User input reaches a shell.", "real": "likely", ' \
             '"reason": "It goes to os.system.", "fix": "Use a list.", ' \
             '"quote": "os.system(cmd)"}\n```'
    http = FakeHttp(openai_ok(fenced))
    p = OpenAICompatible("http://lm:1234/v1", "gpt-x", "k", http)
    answer = p.ask("system", "text", ai.FINDING_SCHEMA)
    assert answer.result == ANSWER and (answer.input_tokens, answer.output_tokens) == (700, 60)
    sent = http.calls[0]
    assert sent["url"] == "http://lm:1234/v1/chat/completions"
    assert sent["headers"] == {"Authorization": "Bearer k"}
    fmt = sent["body"]["response_format"]
    assert fmt["type"] == "json_schema" and fmt["json_schema"]["schema"] == ai.FINDING_SCHEMA
    assert fmt["json_schema"]["strict"] is True and "tools" not in sent["body"]
    assert not sent["stream"] and "stream" not in sent["body"]  # a hosted API answers whole

    def ask(*replies):
        return OpenAICompatible("http://lm/v1", "gpt-x", "", FakeHttp(*replies)).ask(
            "s", "t", ai.FINDING_SCHEMA)  # fmt: skip

    with pytest.raises(AiError, match="declined"):
        ask(openai_ok(None, refusal="I can't help with that."))
    with pytest.raises(AiError, match="cut off"):
        ask(openai_ok("{", finish="length"))
    with pytest.raises(AiError, match="refused the API key"):
        ask(Reply(401, {"error": {"message": "bad key"}}))
    with pytest.raises(AiError, match="no such model"):
        ask(Reply(404, {"error": {"message": "no such model"}}))
    with pytest.raises(Retry, match="slow down") as slow:
        ask(Reply(429, {"error": {"message": "slow down"}}))
    assert slow.value.reached and slow.value.until is None  # it got there: counted
    # Gemini wraps its error in a list.
    overloaded = [{"error": {"code": 503, "status": "UNAVAILABLE",
                             "message": "The model is overloaded. Please try again later."}}]
    with pytest.raises(Retry) as busy:
        ask(Reply(503, overloaded))
    assert str(busy.value) == "The model is overloaded. Please try again later. (HTTP 503)"
    assert busy.value.reached
    with pytest.raises(Retry, match="^HTTP 502$"):
        ask(Reply(502, None))

    listing = Reply(200, {"data": [{"id": "gpt-x"}]})
    assert OpenAICompatible("http://lm/v1", "gpt-x", "", FakeHttp(listing)).check() is None
    gemini = Reply(200, {"data": [{"id": "models/gemini-3.8-flash"}, {"id": None}, "x"]})
    for model in ("gemini-3.8-flash", "models/gemini-3.8-flash"):
        assert OpenAICompatible("http://g/v1beta/openai", model, "",
                                FakeHttp(gemini)).check() is None  # fmt: skip
    assert "doesn't list" in OpenAICompatible("http://g/v1beta/openai", "gemini-9", "",
                                              FakeHttp(gemini)).check()  # fmt: skip
    assert "doesn't list" in OpenAICompatible("http://lm/v1", "other", "",
                                              FakeHttp(listing)).check()  # fmt: skip
    # Not every server lists its models: that's no reason to complain.
    assert OpenAICompatible("http://lm/v1", "m", "", FakeHttp(Reply(404, None))).check() is None


def test_reasoning_effort():
    """Sent when set, each slot its own, and only by the openai provider."""
    def body(n=1, **kw):
        http = FakeHttp(openai_ok(json.dumps(ANSWER)))
        p, _ = ai_providers.make(settings(**kw), n, http=http)
        p.ask("s", "t", ai.FINDING_SCHEMA)
        return http.calls[-1]["body"]

    one = {"ai_provider": "openai", "ai_base_url": "http://lm/v1", "ai_model": "m"}
    two = {"ai_2_provider": "openai", "ai_2_base_url": "http://lm/v1", "ai_2_model": "m"}
    assert "reasoning_effort" not in body(**one)
    assert body(**one, ai_reasoning_effort="high")["reasoning_effort"] == "high"
    assert "reasoning_effort" not in body(2, **one, **two, ai_reasoning_effort="high")
    assert body(2, **two, ai_2_reasoning_effort="low")["reasoning_effort"] == "low"
    p, _ = ai_providers.make(settings(ai_provider="llamacpp", ai_reasoning_effort="high"))
    assert p.effort == ""
    with pytest.raises(ValueError, match="ai_reasoning_effort"):
        settings(ai_reasoning_effort="hihg")


def llama_props(n_ctx=32768):
    return Reply(200, {"default_generation_settings": {"n_ctx": n_ctx}, "total_slots": 1})


LLAMA_UP = Reply(200, {"status": "ok"})
LLAMA_LOADING = Reply(503, {"error": {"code": 503, "message": "Loading model",
                                      "type": "unavailable_error"}})  # fmt: skip
ONE_MODEL = Reply(200, {"object": "list", "data": [{"id": "/models/Qwen4-14B-Q4_K_M.gguf"}]})
TWO_MODELS = Reply(200, {"data": [{"id": "qwen"}, {"id": "gemma"}]})


def test_errors_keep_what_the_server_said_for_the_log():
    """The request shows a line of why; `detail` keeps the rest, for the log."""
    def ask(*replies):
        with pytest.raises((AiError, Retry)) as raised:
            OpenAICompatible("http://lm/v1", "gpt-x", "", FakeHttp(*replies)).ask(
                "s", "t", ai.FINDING_SCHEMA)  # fmt: skip
        return raised.value

    quota = ask(gemini_quota((DAILY, 20)))
    assert str(quota) == f"Quota used up: {DAILY}, limit 20 (HTTP 429)"
    assert quota.detail.startswith("HTTP 429: [\n  {\n")
    for said in ("generate_content_free_tier_requests", "check your plan", "RetryInfo", "43s"):
        assert said in quota.detail  # all of it, not only the quota's name
    gateway = ask(Reply(502, None, "<html><h1>502 Bad Gateway</h1></html>"))
    assert (str(gateway), gateway.detail) == ("HTTP 502",
                                              "HTTP 502: <html><h1>502 Bad Gateway</h1></html>")
    assert ask(Reply(503, None)).detail is None  # nothing more to say
    cut = ask(openai_ok('{"summary": "It', finish="length"))
    assert cut.detail == 'Its answer (15 characters):\n{"summary": "It'
    garbled = ask(openai_ok("Sure! Here it is."))
    assert str(garbled) == "The answer wasn't in the expected form."
    assert garbled.detail.startswith("Not JSON: Expecting value: line 1 column 1 (char 0). "
                                     "Its answer (17 characters):\nSure! Here it is.")
    declined = ask(openai_ok(None, refusal="I can't help with that."))
    assert declined.detail == "I can't help with that."

    too_long = Reply(400, {"error": "the input length exceeds the context length"})
    with pytest.raises(AiError) as raised:
        Ollama("http://o", "qwen3:4b", 32768, FakeHttp(too_long)).ask("s", "t", ai.FINDING_SCHEMA)
    assert raised.value.detail == ('HTTP 400: {\n  "error": "the input length exceeds the '
                                   'context length"\n}')  # fmt: skip

    long = "".join(f"{n:05}" for n in range(2000))  # 10000 characters
    kept = ai_providers._long(long)
    assert kept.startswith(long[:2000]) and kept.endswith(long[-2000:])
    assert len(kept) == ai_providers.DETAIL_CHARS + 3  # and "\n…\n" between


def test_llamacpp_needs_no_model_name():
    p, off = ai_providers.make(settings(ai_provider="llamacpp"))
    assert off == "" and (p.name, p.model) == ("llamacpp", "")
    assert (p.root, p.url) == ("http://host.docker.internal:8080",
                               "http://host.docker.internal:8080/v1")  # fmt: skip
    p, _ = ai_providers.make(settings(ai_2_provider="llamacpp", ai_2_model="qwen",
                                      ai_2_base_url="http://gpu.lan:8080/v1/",
                                      ai_2_api_key="k"), 2)  # fmt: skip
    assert (p.root, p.url, p.model) == ("http://gpu.lan:8080", "http://gpu.lan:8080/v1", "qwen")
    assert p.headers == {"Authorization": "Bearer k"} and p.model_var == "SCENTRY_AI_2_MODEL"
    assert ai_providers.PROVIDERS["llamacpp"] == "llama.cpp"


def test_llamacpp_setup_check():
    def check(model, *replies):
        p = LlamaCpp("http://l:8080", model, "", FakeHttp(*replies))
        return p.check(), p.model

    # No model named: the one it serves, by its alias or its file's name.
    assert check("", LLAMA_UP, ONE_MODEL, llama_props()) == (None, "Qwen4-14B-Q4_K_M")
    # A server with one model answers to any name.
    assert check("local", LLAMA_UP, ONE_MODEL, llama_props()) == (None, "local")
    # Still loading its model: no problem, requests wait for it.
    assert check("", LLAMA_LOADING) == (None, "")
    assert "Can't reach" in check("", Retry("Can't reach l:8080"))[0]
    assert "doesn't look like llama-server (HTTP 404)" in check("", Reply(404, None))[0]
    # Its router mode serves several: one must be named, and be one of them.
    no_props = Reply(200, {"role": "router"})
    problem, _ = check("", LLAMA_UP, TWO_MODELS, no_props)
    assert problem == "llama-server serves several models: name one with SCENTRY_AI_MODEL"
    assert check("llama", LLAMA_UP, TWO_MODELS, no_props)[0] == \
        "llama-server doesn't serve a model llama"  # fmt: skip
    assert check("gemma", LLAMA_UP, TWO_MODELS, no_props) == (None, "gemma")
    # Too little context for a long scan review.
    problem, _ = check("m", LLAMA_UP, ONE_MODEL, llama_props(8192))
    assert "8192 tokens of context" in problem and "bigger -c" in problem


def test_llamacpp_refuses_what_wont_fit_counting_with_its_tokenizer():
    http = FakeHttp(llama_props(), openai_ok(json.dumps(ANSWER)))
    answer = LlamaCpp("http://l:8080/v1", "local", "", http).ask("s", "t", ai.FINDING_SCHEMA)
    assert answer.result == ANSWER
    assert [c["url"] for c in http.calls] == ["http://l:8080/props",
                                              "http://l:8080/v1/chat/completions"]  # fmt: skip
    sent = http.calls[1]["body"]
    assert sent["response_format"]["json_schema"]["schema"] == ai.FINDING_SCHEMA
    # Sampling: the server's. Streamed, so a long answer isn't cut off by the timeout.
    assert set(sent) == {"model", "messages", "response_format", "stream", "stream_options"}
    assert sent["stream"] is True and http.calls[1]["stream"] is True

    big = "x" * 30000  # guessed at 10000 tokens: with room for the answer, over 16384
    tokens = Reply(200, {"tokens": list(range(6000))})
    http = FakeHttp(llama_props(16384), tokens, openai_ok(json.dumps(ANSWER)))
    LlamaCpp("http://l", "local", "", http).ask("s", big, ai.FINDING_SCHEMA)
    assert http.calls[1]["url"] == "http://l/tokenize"
    assert http.calls[1]["body"] == {"content": f"s\n\n{big}"}
    assert http.calls[2]["url"] == "http://l/v1/chat/completions"  # counted, it fits

    http = FakeHttp(llama_props(16384), Reply(200, {"tokens": list(range(9000))}))
    with pytest.raises(AiError, match=r"Too much to send: 9000 tokens.* 16384, 8192 of them"):
        LlamaCpp("http://l", "local", "", http).ask("s", big, ai.FINDING_SCHEMA)
    assert len(http.calls) == 2  # nothing sent
    # A tokenizer that won't say: the cautious guess stands.
    http = FakeHttp(llama_props(16384), Reply(404, None))
    with pytest.raises(AiError, match="Too much to send: 10000 tokens"):
        LlamaCpp("http://l", "local", "", http).ask("s", big, ai.FINDING_SCHEMA)
    # Where it doesn't say its context (its router mode), it's sent: the server judges.
    http = FakeHttp(Reply(200, {"role": "router"}), openai_ok(json.dumps(ANSWER)))
    LlamaCpp("http://l", "qwen", "", http).ask("s", big, ai.FINDING_SCHEMA)
    assert http.calls[1]["url"] == "http://l/v1/chat/completions"


def test_llamacpp_errors():
    def ask(*replies, model="local"):
        return LlamaCpp("http://l", model, "", FakeHttp(*replies)).ask(
            "s", "t", ai.FINDING_SCHEMA)  # fmt: skip

    with pytest.raises(Retry, match="^llama-server is loading its model$") as loading:
        ask(LLAMA_LOADING)
    with pytest.raises(Retry, match="^HTTP 500$") as failing:
        ask(llama_props(), Reply(500, None))
    assert not loading.value.reached and not failing.value.reached  # no quota to count
    with pytest.raises(Retry, match="^llama-server is loading its model$"):
        ask(llama_props(), LLAMA_LOADING)
    too_long = Reply(400, {"error": {"code": 400, "type": "exceed_context_size_error",
                                     "message": "the request exceeds the available context "
                                                "size, try increasing it"}})  # fmt: skip
    with pytest.raises(AiError, match="exceeds the available context size.*-c option"):
        ask(llama_props(), too_long)
    with pytest.raises(AiError, match="refused the API key"):
        ask(Reply(401, None), Reply(401, {"error": {"message": "Invalid API Key"}}))
    with pytest.raises(AiError, match="cut off"):
        ask(llama_props(), openai_ok("{", finish="length"))
    with pytest.raises(AiError, match="serves several models"):
        ask(TWO_MODELS, model="")


def test_llamacpp_names_its_model_once_it_answers(tmp_path):
    s = settings().model_copy(update={"database_url": f"sqlite:///{tmp_path / 'l.db'}"})
    db.configure(s.database_url)
    with db.SessionLocal() as session:
        t = Target(name="app", profile="owned", source="https://git.example/me/app.git",
                   private=False)  # fmt: skip
        session.add(t)
        session.flush()
        f = Finding(target_id=t.id, fingerprint="x", scanner="semgrep", rule_id="r",
                    title="Shell injection", severity="high")  # fmt: skip
        session.add(f)
        session.commit()
        ai.request(session, "finding", f.id, t.id, "admin")
        # It was still loading when the service started, so it had no name then.
        p = LlamaCpp("http://l", "", "", FakeHttp(ONE_MODEL, llama_props(),
                                                  openai_ok(json.dumps(ANSWER))))  # fmt: skip
        assert ai.run_once(session, p, s) == "done"
        assert ai.state_row(session).model == "Qwen4-14B-Q4_K_M"


def test_http_unreachable_is_retried_and_silence_is_an_error():
    with socket.socket() as s:  # a port nothing listens on
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(Retry, match=f"^Can't reach 127.0.0.1:{port}: ") as unreachable:
        Http(5)("GET", f"http://me:hunter22@127.0.0.1:{port}/api/tags")
    assert unreachable.value.detail.startswith(f"GET http://127.0.0.1:{port}/api/tags: ")
    assert "hunter22" not in f"{unreachable.value} {unreachable.value.detail}"

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    accepted = []
    threading.Thread(target=lambda: accepted.append(server.accept()), daemon=True).start()
    try:
        with pytest.raises(AiError, match="No answer within 1 s"):
            Http(1)("POST", f"http://127.0.0.1:{server.getsockname()[1]}/api/chat", {"x": 1})
    finally:
        for conn, _ in accepted:
            conn.close()
        server.close()


def event(delta=None, finish=None, **more):
    """One line of a streamed chat completion, as llama-server sends it."""
    choices = [] if delta is None and finish is None else \
        [{"index": 0, "delta": delta or {}, "finish_reason": finish}]  # fmt: skip
    return b"data: " + json.dumps({"object": "chat.completion.chunk", "model": "qwen4",
                                   "choices": choices, **more}).encode() + b"\n"  # fmt: skip


WRITTEN = json.dumps(ANSWER)
STREAM = [event({"role": "assistant", "content": None}), b"\n",
          event({"reasoning_content": "The input "}), b"\n",
          event({"reasoning_content": "reaches os.system."}), b"\n",
          b": ping\n", b"\n",
          *[event({"content": WRITTEN[i:i + 20]}) for i in range(0, len(WRITTEN), 20)],
          event({}, finish="stop"), b"\n",
          event(usage={"prompt_tokens": 700, "completion_tokens": 60}), b"\n",
          b"data: [DONE]\n", b"\n"]  # fmt: skip


def clock(*times):
    return iter(times).__next__


def test_a_streamed_answer_is_put_together():
    reply = ai_providers._streamed(STREAM, 600, 0.0, clock=lambda: 1.0)
    assert reply == Reply(200, {"model": "qwen4",
                                "usage": {"prompt_tokens": 700, "completion_tokens": 60},
                                "choices": [{"finish_reason": "stop", "message": {
                                    "content": WRITTEN, "refusal": None}}]})  # fmt: skip
    answer = LlamaCpp("http://l", "local", "", FakeHttp(llama_props(), reply)).ask(
        "s", "t", ai.FINDING_SCHEMA)  # fmt: skip
    assert (answer.result, answer.model) == (ANSWER, "qwen4")
    assert (answer.input_tokens, answer.output_tokens) == (700, 60)
    # A server that sends no [DONE] has still finished.
    assert ai_providers._streamed(STREAM[:-2], 600, 0.0, clock=lambda: 1.0) == reply


def test_a_model_is_given_up_only_when_it_stops_writing():
    def stream(lines, *times):
        return ai_providers._streamed(lines, 600, 0.0, clock=clock(*times))

    # Thinking for 50 minutes, a piece every 8: well over the timeout, and never cut off.
    thinking = [event({"reasoning_content": "Hmm. "}) for _ in range(6)]
    end = [event({"content": WRITTEN}), event({}, finish="stop")]
    reply = stream(thinking + end, 480, 960, 1440, 1920, 2400, 2880, 2900, 2901)
    assert json.loads(reply.data["choices"][0]["message"]["content"]) == ANSWER
    # The server's pings keep the connection open, but aren't the model writing.
    ping = b": ping\n"
    wrote = [event({"reasoning_content": "Hmm. "}), event({"content": '{"summary": '})]
    with pytest.raises(ai_providers.Stalled) as stalled:
        stream(wrote + [ping, ping, ping] + end, 90, 100, 400, 690, 701)
    assert str(stalled.value) == ("It wrote 1 piece of thinking and 12 characters of its "
                                  "answer, the last 100 s after the request was sent, then "
                                  'nothing. Its answer so far:\n{"summary": ')  # fmt: skip
    with pytest.raises(ai_providers.Stalled, match="^Nothing of an answer came: the server "
                                                   "may have been busy"):  # fmt: skip
        stream([ping, ping, ping] + end, 300, 590, 610)  # waiting for a slot, reading
    # Ended without finishing: the connection dropped.
    with pytest.raises(ConnectionError):
        stream([event({"content": "{"})], 1)
    # Failed on the way: as if it had failed at once.
    failed = b'data: {"error": {"code": 500, "message": "boom", "type": "server_error"}}\n'
    reply = stream([event({"reasoning_content": "Hmm. "}), failed], 1, 2)
    assert reply == Reply(500, {"error": {"code": 500, "message": "boom",
                                          "type": "server_error"}})  # fmt: skip
    too_long = (b'data: {"error": {"code": 400, "type": "exceed_context_size_error", '
                b'"message": "the request exceeds the available context size"}}\n')
    reply = stream([too_long], 1)
    with pytest.raises(AiError, match="exceeds the available context size.*-c option"):
        LlamaCpp("http://l", "local", "", FakeHttp(llama_props(), reply)).ask(
            "s", "t", ai.FINDING_SCHEMA)  # fmt: skip


@contextlib.contextmanager
def server(respond):
    """A local HTTP server; respond(handler) answers each POST."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                respond(self)
            except OSError:  # the client gave up
                self.close_connection = True

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()


def send_events(handler, lines, pause=0.0, end=True):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Transfer-Encoding", "chunked")
    handler.end_headers()
    for line in lines:
        time.sleep(pause)
        handler.wfile.write(b"%x\r\n%s\r\n" % (len(line), line))
        handler.wfile.flush()
    if end:
        handler.wfile.write(b"0\r\n\r\n")
    else:  # dropped mid-answer
        handler.close_connection = True


def test_http_reads_a_streamed_answer():
    def respond(handler):
        if handler.path == "/whole":  # a server that doesn't stream
            body = json.dumps({"choices": []}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        elif handler.path == "/pings":
            send_events(handler, [event({"reasoning_content": "Hmm. "})] + [b": ping\n"] * 10,
                        pause=0.2)  # fmt: skip
        elif handler.path == "/dropped":
            send_events(handler, [event({"content": "{"})], end=False)
        elif handler.path == "/gateway":
            body = b"<html><h1>502 Bad Gateway</h1></html>"
            handler.send_response(502)
            handler.send_header("Content-Type", "text/html")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
        else:
            send_events(handler, STREAM)

    with server(respond) as url:
        reply = Http(5)("POST", f"{url}/v1/chat/completions", {"stream": True}, stream=True)
        assert reply.data["choices"][0]["message"]["content"] == WRITTEN
        assert Http(5)("POST", f"{url}/whole", {}, stream=True) == Reply(200, {"choices": []})
        with pytest.raises(AiError, match=r"^The model wrote nothing for 1 s \(SCENTRY_AI") \
                as stalled:  # fmt: skip
            Http(1)("POST", f"{url}/pings", {}, stream=True)
        assert stalled.value.detail == (f"POST {url}/pings\nIt wrote 1 piece of thinking and "
                                        "0 characters of its answer, the last 0 s after the "
                                        "request was sent, then nothing.")  # fmt: skip
        with pytest.raises(Retry):
            Http(5)("POST", f"{url}/dropped", {}, stream=True)
        # An error page, not JSON: kept as it was, for the log.
        assert Http(5)("POST", f"{url}/gateway", {}) == \
            Reply(502, None, "<html><h1>502 Bad Gateway</h1></html>")  # fmt: skip


def test_a_slow_model_is_not_taken_for_an_interrupted_one(tmp_path):
    s = settings(ai_timeout=3600)
    s = s.model_copy(update={"database_url": f"sqlite:///{tmp_path / 'p.db'}"})
    db.configure(s.database_url)
    with db.SessionLocal() as session:
        t = Target(name="app", profile="owned", source="https://git.example/me/app.git",
                   private=False)  # fmt: skip
        session.add(t)
        session.flush()
        f = Finding(target_id=t.id, fingerprint="x", scanner="semgrep", rule_id="r",
                    title="Shell injection", severity="high")  # fmt: skip
        session.add(f)
        session.commit()
        note = ai.request(session, "finding", f.id, t.id, "admin")
        note.status, note.started_at = "running", utcnow()
        session.commit()
        later = utcnow() + ai.STUCK + ai.STUCK  # 30 minutes: still within its hour
        p = Ollama("http://o", "qwen3:4b", 32768, FakeHttp())
        assert ai.run_once(session, p, s, later) == "idle"
        assert note.status == "running"


def test_the_portal_names_the_model(tmp_path):
    from scentry.web.app import create_app

    s = settings().model_copy(update={"database_url": f"sqlite:///{tmp_path / 'w.db'}"})
    client = TestClient(create_app(s), follow_redirects=False)
    with db.SessionLocal() as session:
        t = Target(name="app", profile="owned", source="https://git.example/me/app.git",
                   private=False)  # fmt: skip
        session.add(t)
        session.flush()
        scan = Scan(target_id=t.id, status="done", score=80, verdict="B", complete=True)
        session.add(scan)
        session.flush()
        session.add(Finding(target_id=t.id, fingerprint="x", scanner="semgrep", rule_id="r",
                            title="Shell injection", severity="high",
                            last_seen_scan_id=scan.id))  # fmt: skip
        state = ai.state_row(session)
        state.configured, state.provider, state.model, state.seen_at = (
            True, "ollama", "qwen3:4b", utcnow())  # fmt: skip
        session.commit()
    auth = ("admin", "pw")
    page = client.get("/findings/1", auth=auth).text
    assert "Explain with qwen3:4b" in page and "Claude" not in page
    system = client.get("/system", auth=auth).text
    assert "<strong>qwen3:4b</strong> · Ollama" in system and "easier to mislead" in system
    client.post("/findings/1/explain", auth=auth)
    assert "qwen3:4b is answering" in client.get("/findings/1", auth=auth).text


@pytest.mark.skipif(not os.environ.get("SCENTRY_TEST_OLLAMA"),
                    reason="set SCENTRY_TEST_OLLAMA=<url>|<model> to ask a real Ollama")
def test_ollama_for_real():
    url, _, model = os.environ["SCENTRY_TEST_OLLAMA"].partition("|")
    p = Ollama(url, model, 16384, Http(600))
    assert p.check() is None
    text = ("<material>\nFinding: [high] Shell injection\nLocation: app.py:3\n"
            "Evidence (from the scanned code):\nos.system('ping ' + request.args['host'])\n"
            "</material>\n\n" + DEFAULTS["finding.mine"] + "\n" + DEFAULTS["finding.fields"])
    answer = p.ask(DEFAULTS.system, text, ai.FINDING_SCHEMA)
    assert answer.result["real"] in ("likely", "unlikely", "unclear") and answer.output_tokens
    # More than fits, but not by Scentry's estimate (emoji are several tokens each):
    # Ollama itself must refuse it, not quietly cut it and answer.
    with pytest.raises(AiError, match="exceeds|longer than"):
        p.ask(DEFAULTS.system, "🦀" * 20_000, ai.FINDING_SCHEMA)
    with pytest.raises(AiError, match="pull"):
        Ollama(url, "no-such-model:1b", 8192, Http(60)).ask("s", "t", ai.FINDING_SCHEMA)


def gemini_quota(*quotas, message=None):
    """Gemini's answer when a quota is used up: each (quota id, limit)."""
    error = {"code": 429, "status": "RESOURCE_EXHAUSTED",
             "message": message or "You exceeded your current quota, please check your plan "
                                   "and billing details.",
             "details": [{"@type": "type.googleapis.com/google.rpc.QuotaFailure",
                          "violations": [{"quotaMetric": "generativelanguage.googleapis.com/"
                                                         "generate_content_free_tier_requests",
                                          "quotaId": q, "quotaValue": str(limit),
                                          "quotaDimensions": {"location": "global",
                                                              "model": "gemini-3.8-flash"}}
                                         for q, limit in quotas]},
                         {"@type": "type.googleapis.com/google.rpc.RetryInfo",
                          "retryDelay": "43s"}]}  # fmt: skip
    return Reply(429, [{"error": error}])


DAILY = "GenerateRequestsPerDayPerProjectPerModel-FreeTier"
PER_MINUTE = "GenerateRequestsPerMinutePerProjectPerModel-FreeTier"


def test_gemini_says_which_quota_is_used_up():
    """A quota used up is named, with its limit, rather than cut off after Gemini's two
    links; a daily one is waited out until Google renews it."""
    def ask(reply):
        gemini = OpenAICompatible("https://g/v1beta/openai", "gemini-3.8-flash", "k",
                                  FakeHttp(reply))  # fmt: skip
        with pytest.raises(Retry) as e:
            gemini.ask("s", "t", ai.FINDING_SCHEMA)
        return e.value

    before = utcnow()
    daily = ask(gemini_quota((DAILY, 20)))
    assert str(daily) == f"Quota used up: {DAILY}, limit 20 (HTTP 429)"
    assert daily.reached
    assert daily.until in (ai_providers.google_day_end(before),
                           ai_providers.google_day_end(utcnow()))  # fmt: skip
    minute = ask(gemini_quota((PER_MINUTE, 5)))
    assert str(minute) == f"Quota used up: {PER_MINUTE}, limit 5 (HTTP 429)"
    assert minute.until is None  # asked again as usual
    assert ask(gemini_quota((PER_MINUTE, 5), (DAILY, 20))).until  # the daily one wins

    # Without the details, the message from the quota on.
    said = ("You exceeded your current quota, please check your plan and billing details. "
            "For more information on this error, head to: https://aistudio.google.com/docs/"
            "rate-limits. To monitor your current usage, head to: https://ai.dev/rate-limit. "
            "\n* Quota exceeded for metric: generativelanguage.googleapis.com/"
            "generate_content_free_tier_requests, limit: 20, model: gemini-3.8-flash\n"
            "Please retry in 43.6s.")  # fmt: skip
    bare = ask(Reply(429, [{"error": {"code": 429, "message": said}}]))
    assert str(bare) == ("Quota exceeded for metric: generativelanguage.googleapis.com/"
                         "generate_content_free_tier_requests, limit: 20, model: "
                         "gemini-3.8-flash Please retry in 43.6s. (HTTP 429)")  # fmt: skip
    assert bare.until is None


@pytest.mark.parametrize(("now", "renewed"), [
    ("2026-12-07 23:24", "2026-12-08 08:05"),  # 15:24 in California
    ("2026-12-08 07:59", "2026-12-08 08:05"),
    ("2026-12-08 08:00", "2026-12-09 08:05"),  # just renewed
    ("2026-07-01 06:59", "2026-07-01 07:05"),  # daylight time: midnight is 07:00 UTC
    ("2026-07-01 07:00", "2026-07-02 07:05"),
    ("2026-03-07 12:00", "2026-03-08 08:05"),  # daylight time starts at 2am on 8 March
    ("2026-03-08 12:00", "2026-03-09 07:05"),
    ("2026-10-31 12:00", "2026-11-01 07:05"),  # and ends at 2am on 1 November
    ("2026-11-01 08:30", "2026-11-02 08:05"),  # 1:30, the first time
    ("2026-11-01 09:30", "2026-11-02 08:05"),  # and the second
    ("2026-12-31 20:00", "2027-01-01 08:05"),
])  # fmt: skip
def test_when_google_renews_a_daily_quota(now, renewed):
    def at(s):
        return datetime.datetime.strptime(s, "%Y-%m-%d %H:%M")

    assert ai_providers.google_day_end(at(now)) == at(renewed)


def test_google_day_end_keeps_to_californias_clock():
    """Checked against the time zone database, where there is one, every half hour."""
    zoneinfo = pytest.importorskip("zoneinfo")
    try:
        la = zoneinfo.ZoneInfo("America/Los_Angeles")
    except zoneinfo.ZoneInfoNotFoundError:
        pytest.skip("no time zone database")
    now = datetime.datetime(2026, 1, 1)
    while now < datetime.datetime(2029, 1, 1):
        local = now.replace(tzinfo=datetime.UTC).astimezone(la)
        midnight = datetime.datetime.combine(local.date() + datetime.timedelta(days=1),
                                             datetime.time(), la)  # fmt: skip
        assert ai_providers.google_day_end(now) == (
            midnight.astimezone(datetime.UTC).replace(tzinfo=None) + QUOTA_SLACK), now
        now += datetime.timedelta(minutes=30)


def test_a_daily_quota_used_up_is_waited_out(tmp_path, monkeypatch):
    """Gemini's daily quota used up: the model isn't asked again (to be refused, and
    counted, again) until the quota is renewed, and the request isn't given up."""
    monkeypatch.setattr(ai, "MAX_TRIES", 1)
    s = settings().model_copy(update={"database_url": f"sqlite:///{tmp_path / 'q.db'}"})
    db.configure(s.database_url)
    with db.SessionLocal() as session:
        t = Target(name="app", profile="owned", source="https://git.example/me/app.git",
                   private=False)  # fmt: skip
        session.add(t)
        session.flush()
        f = Finding(target_id=t.id, fingerprint="x", scanner="semgrep", rule_id="r",
                    title="Shell injection", severity="high")  # fmt: skip
        session.add(f)
        session.commit()
        note = ai.request(session, "finding", f.id, t.id, "admin")
        http = FakeHttp(gemini_quota((DAILY, 20)), openai_ok(json.dumps(ANSWER)))
        gemini = OpenAICompatible("https://g/v1beta/openai", "gemini-3.8-flash", "k", http)
        assert ai.run_once(session, gemini, s) == "retry"
        state = ai.state_row(session)
        assert (note.status, note.tries, state.used) == ("queued", 1, 1)
        assert note.error == state.error == f"Quota used up: {DAILY}, limit 20 (HTTP 429)"
        assert state.wait_until > utcnow() + datetime.timedelta(minutes=5)
        almost = state.wait_until - datetime.timedelta(minutes=1)
        assert ai.run_once(session, gemini, s, almost) == "wait"
        assert ai.run_once(session, gemini, s, state.wait_until) == "done"
        assert (note.status, state.used, state.wait_until) == ("done", 2, None)
        assert len(http.calls) == 2


def test_an_answer_split_over_several_objects_is_put_together():
    """DeepSeek, asked for one JSON object, has written each field in an object of its own,
    one to a line. That much is forgiven; anything else that isn't one object is not."""
    from scentry import ai_providers

    schema = {"type": "object", "required": ["overview", "priorities", "advice"],
              "properties": {"overview": {"type": "string"}, "advice": {"type": "string"},
                             "priorities": {"type": "array", "items": {"type": "string"}}}}
    split = ('{"overview": "Calm."}\n{"priorities": ["vite"]}\n'
             '{"advice": "Update vite."}\n')  # fmt: skip
    whole = {"overview": "Calm.", "priorities": ["vite"], "advice": "Update vite."}
    assert ai_providers.parse(split, schema) == whole
    assert ai_providers.parse(f"```json\n{split}```", schema) == whole
    for bad, said in (
        ('{"overview": "A."}\n{"overview": "B."}', "Not JSON: Extra data"),  # a field twice
        ('{"overview": "A."}\n["vite"]', "Not JSON: Extra data"),  # not an object
        ('{"overview": "A."}\n{"priorities": [', "Not JSON: Extra data"),  # cut off
        ('{"overview": "A."}\nThat is all.', "Not JSON: Extra data"),  # words after it
        ('{"overview": "A."}\n{"advice": "B."}',  # a field missing
         "Not what was asked for: the answer has no priorities."),
    ):
        with pytest.raises(AiError) as raised:
            ai_providers.parse(bad, schema)
        assert raised.value.detail.startswith(said), bad


def test_fields_nobody_asked_for_are_left_out():
    """DeepSeek has ended a complete review with an empty "priorities_note". What was asked
    for still has to be there, and an answer that is turned down says what is wrong."""
    from scentry import ai, ai_providers

    review = {"overview": "Calm.", "priorities": [{"title": "vite", "why": "Old."}],
              "noise": [], "advice": "Update vite."}  # fmt: skip
    extra = {**review, "priorities": [{**review["priorities"][0], "severity": "low"}],
             "priorities_note": ""}  # fmt: skip
    assert ai_providers.parse(json.dumps(extra), ai.SCAN_SCHEMA) == review

    finding = {"summary": "s", "real": "likely", "reason": "r", "fix": "f", "quote": "q"}
    for schema, bad, said in (
        (ai.SCAN_SCHEMA, {**review, "priorities": [{"title": "vite", "note": "x"}]},
         "priorities[0] has no why"),
        (ai.SCAN_SCHEMA, {**review, "priorities": ["vite"]}, "priorities[0] isn't an object"),
        (ai.SCAN_SCHEMA, {**review, "noise": {}}, "noise isn't a list"),
        (ai.SCAN_SCHEMA, {**review, "advice": None}, "advice isn't text"),
        (ai.SCAN_SCHEMA, [review], "the answer isn't an object"),
        (ai.FINDING_SCHEMA, {**finding, "real": "<maybe>"},
         "real isn't one of likely, unlikely, unclear"),
    ):  # fmt: skip
        with pytest.raises(AiError) as raised:
            ai_providers.parse(json.dumps(bad), schema)
        assert raised.value.detail.startswith(f"Not what was asked for: {said}. Its answer")


def test_a_field_that_was_to_be_empty_may_be_left_out():
    """Asked to leave scanner, rule, files and quote empty for a single finding, DeepSeek
    has left them out. What an answer can't do without is still asked for."""
    from scentry import ai, ai_providers

    item = {"title": "B606 in accounts.py", "why": "A fixed command."}
    empty = {"scanner": "", "rule": "", "files": "", "quote": ""}
    review = {"overview": "Calm.", "priorities": [], "noise": [item, {**item, "rule": None}],
              "advice": "Nothing."}  # fmt: skip
    got = ai_providers.parse(json.dumps(review), ai.SCAN_SCHEMA)
    assert got["noise"] == [{**item, **empty}] * 2
    for noise in ({"noise": None}, {}):
        answer = {k: v for k, v in review.items() if k != "noise"} | noise
        assert ai_providers.parse(json.dumps(answer), ai.SCAN_SCHEMA)["noise"] == []
    finding = {"summary": "s", "real": "unclear", "reason": "r", "fix": "f"}
    assert ai_providers.parse(json.dumps(finding), ai.FINDING_SCHEMA) == {**finding, "quote": ""}

    for left_out in ("overview", "priorities", "advice"):
        answer = {k: v for k, v in review.items() if k != left_out}
        with pytest.raises(AiError) as raised:
            ai_providers.parse(json.dumps(answer), ai.SCAN_SCHEMA)
        assert f"the answer has no {left_out}." in raised.value.detail
    with pytest.raises(AiError) as raised:
        ai_providers.parse(json.dumps({**review, "noise": [{"title": "B606"}]}), ai.SCAN_SCHEMA)
    assert "noise[0] has no why." in raised.value.detail


def test_a_brace_left_over_from_the_json_is_taken_off():
    from scentry import ai_providers

    schema = {"type": "object", "required": ["advice", "fix"],
              "properties": {"advice": {"type": "string"}, "fix": {"type": "string"}}}
    got = ai_providers.parse(json.dumps({"advice": "keep the rest visible.}",
                                         "fix": "set {\"a\": 1}"}), schema)  # fmt: skip
    assert got == {"advice": "keep the rest visible.", "fix": 'set {"a": 1}'}
