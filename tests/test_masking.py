"""Secrets blanked in a scan's results before they're kept: the ones Gitleaks found, and
hard-coded ones it passes over."""

from __future__ import annotations

import json
import time
import types

import pytest

from scentry import db, export, findings, masking, pipeline, worker
from scentry.config import Settings
from scentry.models import Finding, Target
from scentry.scanners import Scanner
from scentry.scanners import barkley as barkley_scanner
from scentry.scanners.base import RawFinding, ScannerRun
from scentry.web import report as barkley_report

PW = "hunter" + "2"

SECRETS = [  # (the code, the file it is in, the value in it)
    (f'password = "{PW}"', "a.py", PW),
    (f'DB_PASSWORD: str = "{PW}"', "a.py", PW),
    (f'connect(host="db.example.com", user="app", password="{PW}")', "a.py", PW),
    (f'def login(user, password="{PW}"):', "a.py", PW),
    (f'cfg = {{"password": "{PW}", "user": "me"}}', "a.py", PW),
    (f'os.environ.get("DB_PASSWORD", "{PW}")', "a.py", PW),
    (f'password = """{PW}"""', "a.py", PW),
    (f'password = "{PW}', "a.py", PW),  # an excerpt cut short
    ('if password == "root":', "a.py", "root"),
    ('app.config["SECRET_KEY"] = "my-secret-key"', "a.py", "my-secret-key"),
    ('dbpassword = "changeme"', "a.py", "changeme"),
    ("const apiKey = `abc-123-def`;", "a.js", "abc-123-def"),
    ('var clientSecret = "s3cret!";', "a.cs", "s3cret!"),
    (f'builder.setPassword("{PW}")', "a.java", PW),
    (f'"Server=db;User Id=app;Password={PW};Trusted=no"', "a.cs", PW),
    (f'create_engine("postgresql://app:{PW}@db/app")', "a.py", PW),
    ('"https://api.example.com/x?api_key=abc123&y=1"', "a.py", "abc123"),
    (f'run("mysqldump --password={PW} db", shell=True)', "a.py", PW),
    (f"<password>{PW}</password>", "settings.xml", PW),
    (f'{{"name": "DB_PASSWORD", "value": "{PW}"}}', "task.json", PW),
    ('h = "$2b$12$abcdefghijklmnopqrstuv"', "a.py", "$2b$12$abcdefghijklmnopqrstuv"),
    # Settings files, where a value has no quotes.
    (f"POSTGRES_PASSWORD: {PW}", "compose.yaml", PW),
    ("  password: my pass phrase 9  # change", "c.yml", "my pass phrase 9"),
    (f"- name: DB_PASSWORD\n  value: {PW}", "k8s.yaml", PW),
    (f"ENV DB_PASSWORD {PW}", "Dockerfile", PW),
    ("export API_TOKEN=abc123", ".env.prod", "abc123"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc123\nZz9", "key.pem", "MIIabc123"),
]

FINE = [  # what is no secret, and says so to whoever judges the finding
    ('TOKEN_KEY = "access_token"', "a.py"),
    ('token = ""', "a.py"),
    ('password = os.environ["DB_PASSWORD"]', "a.py"),
    ('password = "${DB_PASSWORD}"', "a.py"),
    ('token = f"Bearer {token}"', "a.py"),
    ('token_url = "https://example.com/oauth2/token"', "a.py"),
    ('auth_token = "https://example.com/x"', "a.py"),
    ('max_tokens = "4096"', "a.py"),
    ('tokenizer = "bert-base-7"', "a.py"),
    ('while token != "end":', "a.py"),
    ('if token == "(":', "a.py"),
    ('secret_file = "/run/secrets/key1"', "a.py"),
    ('"password": "Enter your password"', "en.json"),
    ('fields = ["username", "password", "email"]', "a.py"),
    ('__all__ = ["Credentials", "AsyncCredentials"]', "a.py"),
    ('"SELECT 1 FROM t WHERE password = \'" + pw + "\'"', "a.py"),
    ("def token(self) -> AccessToken:\n    \"\"\"The one in use.\"\"\"", "a.py"),
    ("if not password:\n    msg = 'No password was given.'", "a.py"),
    ("password: !secret mqtt_password", "c.yaml"),
    ("password: ${{ secrets.PASSWORD }}", "w.yml"),
    ("  id-token: write\n  persist-credentials: false", "w.yml"),
    ("PASSWORD=$(cat /run/secrets/x)", "x.sh"),
    ("password: string;", "a.ts"),
    ('password = "[secret: 7 letters]"', "a.py"),  # blanked already
]


@pytest.mark.parametrize(("code", "file", "value"), SECRETS)
def test_a_hard_coded_secret_is_blanked(code, file, value):
    shown, found = masking.hide(code, file)
    assert value not in shown and "[secret: " in shown
    assert any(value in f for f in found)


@pytest.mark.parametrize(("code", "file"), FINE)
def test_what_is_no_secret_stays(code, file):
    assert masking.hide(code, file) == (code, set())


def test_a_name_says_whether_it_holds_a_secret():
    for name in ("password", "db_password", "clientSecret", "API_KEY", "smtp-pass", "authtoken",
                 "aws_secret_access_key", "signingKey", "PRIVATE_KEY", "DbPwd"):  # fmt: skip
        assert masking.holds_secret(name), name
    for name in ("tokenizer", "max_tokens", "password_field", "token_type", "secret_name",
                 "compass", "bypass", "key", "user", "passed", "secretary_id"):  # fmt: skip
        assert not masking.holds_secret(name), name


def raw(rule, evidence, message="", file="a.py", line=1, scanner="bandit"):
    return RawFinding(scanner, rule, rule, "low", message=message, file=file, line=line,
                      evidence=evidence)  # fmt: skip


def test_every_finding_loses_the_secrets_and_keeps_its_identity():
    def results():
        return [
            raw("B105", f'password = "{PW}"', f"Possible hardcoded password: '{PW}'"),
            # The same word in quotes in the same file, where nothing says what it is...
            raw("B608", f'q = f(x, "{PW}")', line=9),
            # ...but not in another file: it's too short to be looked for everywhere.
            raw("B608", f'q = f(x, "{PW}")', file="b.py"),
            raw("B106", 'f(password="correct horse")',
                "Possible hardcoded password: 'correct horse'"),
            raw("B608", 'g("correct horse")', file="b.py", line=2),
            # A parser's token: no secret, in the code or in Bandit's words.
            raw("B105", 'if token == "begin":', "Possible hardcoded password: 'begin'", line=3),
            # Only its rule says there's one: then every literal that could be it.
            raw("python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret",
                'jwt.encode(payload, "k3y", algorithm="HS256")', scanner="semgrep", line=4),
            raw("generic.secrets.security.detected-x", "see AbC123def456 there",
                scanner="semgrep", file="README.md"),
        ]  # fmt: skip

    before, after = results(), results()
    masking.Mask().findings([ScannerRun("bandit", "ok", findings=after)])
    assert [f.evidence for f in after] == [
        'password = "[secret: 7 letters and digits]"',
        'q = f(x, "[secret: 7 letters and digits]")',
        f'q = f(x, "{PW}")',
        'f(password="[secret: 13 characters]")',
        'g("[secret: 13 characters]")',
        'if token == "begin":',
        'jwt.encode(payload, "[secret: 3 letters and digits]", algorithm="HS256")',
        "see [secret: 12 letters and digits] there",
    ]
    assert after[0].message == "Possible hardcoded password: '[secret: 7 letters and digits]'"
    assert after[5].message == "Possible hardcoded password: 'begin'"
    # Suppressed before this was blanked, or in a release that didn't: still the same finding.
    assert list(map(findings.fingerprint, after)) == list(map(findings.fingerprint, before))


def test_a_scan_of_your_own_integration_keeps_no_secret(tmp_path):
    """Neither in its findings, nor in Barkley's report, which exports carry too."""
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 't.db'}",
                        work_dir=str(tmp_path / "work"), allow_local_paths=True)  # fmt: skip
    (tmp_path / "work").mkdir()
    (tmp_path / "repo").mkdir()
    key = "Hk4" * 10
    report = {"findings": [
        {"rule_id": "net", "severity": "low", "title": "Calls out", "file": "api.py", "line": 3,
         "message": "It calls api.example.com", "evidence": f'get(url, "{key}")'},
        {"rule_id": "auth", "severity": "low", "title": "Logs in", "file": "api.py", "line": 5,
         "message": "It logs in", "evidence": f'login(password="{PW}")  #' + "x" * 600},
    ], "requests": [{"url": f"https://api.example.com/?api_key={key}", "file": "api.py"}]}

    class Gitleaks(Scanner):
        name, executable = "gitleaks", "python"

        def run(self, ctx):
            ctx.secrets.add(key)
            return ScannerRun("gitleaks", "ok")

    class Barkley(Scanner):
        name, executable = "barkley", "python"

        def run(self, ctx):
            return ScannerRun("barkley", "ok", findings=barkley_scanner.findings_of(report), extra={
                "report": report, "plain": {"about": f'It sends "{key}"'}})  # fmt: skip

    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t = Target(name="mine", profile="owned", source=str(tmp_path / "repo"))
        session.add(t)
        session.flush()
        scan = worker.enqueue(session, t)
        pipeline.run_scan(session, worker.claim(session), settings, [Gitleaks(), Barkley()])
        session.refresh(scan)
        assert scan.status == "done"
        kept = json.dumps([scan.report, scan.plain, scan.scanner_runs])
        exported = json.dumps(export.export_target(session, t)) + json.dumps(
            export.sarif(session, t)) + export.findings_csv(session)  # fmt: skip
        for text in (kept, exported):
            assert key not in text and PW not in text
        assert scan.report["requests"][0]["url"] == (
            "https://api.example.com/?api_key=[secret: 30 letters and digits]")  # fmt: skip
        found = session.query(Finding).order_by(Finding.line).all()
        assert [f.evidence[:44] for f in found] == [
            'get(url, "[secret: 30 letters and digits]")',
            'login(password="[secret: 7 letters and digit']
        # Each still finds its part of the report, for the page's plain words.
        for f, x in zip(found, scan.report["findings"], strict=True):
            assert barkley_report.report_finding(scan.report, f) is x


def test_an_export_gives_no_hash_of_a_blanked_secret():
    """A finding's fingerprint is a hash of its excerpt as it was: with the blanked excerpt
    beside it, a short password could be tried until it fits."""
    def finding(**values):
        return Finding(id=7, target_id=3, fingerprint="ab" * 32, scanner="bandit", rule_id="B105",
                       title="t", severity="low", status="open", message="", **values)

    plain = finding(evidence="eval(x)")
    assert export.finding_dict(plain)["fingerprint"] == "ab" * 32
    blanked = finding(evidence='password = "[secret: 7 letters]"')
    shown = export.finding_dict(blanked)["fingerprint"]
    assert shown != "ab" * 32 and len(shown) == 64
    assert shown == export.finding_dict(blanked)["fingerprint"]  # and stays the same
    blanked.scanner = "gitleaks"  # its fingerprints are made without the secret
    assert export.finding_dict(blanked)["fingerprint"] == "ab" * 32


def test_blanking_stays_quick():
    """Text from scanned code: nothing in it may make a pattern take long."""
    hostile = ['password = "' + "\\" * 5000, "password" * 1000, "a:" * 5000, "--password " * 500,
               '"password", ' * 800, "name: x value: " * 500, "password: a a a a " * 300,
               "<a>" * 2000, "://" + "a:" * 3000, "password : " + "a " * 3000, 'x="""' * 1200,
               "-----BEGIN PRIVATE KEY-----" * 200, "$2b$" * 2000]  # fmt: skip
    started = time.perf_counter()
    for text in hostile:
        masking.hide(text, "a.yaml")
    assert time.perf_counter() - started < 5
    deep = types.SimpleNamespace(v="x")
    nested = deep.v
    for _ in range(200):
        nested = [nested]
    masking.Mask().report(nested)  # no layout is too deep for it
