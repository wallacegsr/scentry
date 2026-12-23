"""A leaked secret's finding keeps the line it is on, with the value blanked: never the
value itself."""

from __future__ import annotations

import base64
import json
import subprocess

from fastapi.testclient import TestClient

from scentry import ai, db, findings, leaks, masking, proc, prompts
from scentry.config import Settings
from scentry.models import Finding, Scan, Target
from scentry.scanners.base import RawFinding, ScanContext
from scentry.scanners.tools import Gitleaks
from scentry.web.app import create_app


def _result(file, line, secret, rule="generic-api-key", commit=""):
    """Shaped as Gitleaks 8.30 writes one."""
    return {"ruleId": rule, "message": {"text": f"{rule} has detected secret for file {file}."},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": file},
                "region": {"startLine": line, "startColumn": 1, "endColumn": 9,
                           "snippet": {"text": secret}}}}],
            "partialFingerprints": {"commitSha": commit, "email": "", "author": "",
                                    "date": "", "commitMessage": ""}}  # fmt: skip


def _doc(*results):
    return {"runs": [{"tool": {"driver": {"name": "gitleaks", "rules": []}},
                      "results": list(results)}]}  # fmt: skip


def _evidence(doc):
    return [r["locations"][0]["physicalLocation"]["region"]["snippet"]["text"]
            for r in doc["runs"][0]["results"]]  # fmt: skip


def test_a_secret_is_described_never_shown():
    assert leaks.describe("4f3c2a1b" * 5) == "[secret: 40 hex digits]"
    assert leaks.describe("123456") == "[secret: 6 digits]"
    assert leaks.describe("Zm9vYmFy") == "[secret: 8 letters and digits]"
    assert leaks.describe("ghp_" + "aB3" * 12) == "[secret: 40 characters]"
    assert leaks.describe("-----BEGIN KEY-----\nMIIabc\n-----END KEY-----") == (
        "[secret: 44 characters on 3 lines]")  # fmt: skip
    # What only stands in for a secret says so.
    assert leaks.describe("AKIAIOSFODNN7EXAMPLE") == (
        "[secret: 20 letters and digits, looks like a placeholder]")  # fmt: skip
    assert leaks.describe("${API_KEY}") == "[secret: 10 characters, looks like a placeholder]"
    assert leaks.describe("x" * 12) == "[secret: 12 letters, looks like a placeholder]"


def test_the_line_is_kept_with_every_secret_on_it_blanked(tmp_path):
    key, other = "sk" + "9f8e7d6c5b4a" * 3, "Tq7" * 8
    (tmp_path / "app.py").write_text(
        f'import os\n\nclient = Client(api_key="{key}", backup="{other}")  # prod\n')
    doc = _doc(_result("app.py", 3, key), _result("app.py", 3, other, rule="other"))
    leaks.blank(doc, tmp_path, 10)
    assert key not in json.dumps(doc) and other not in json.dumps(doc)
    line = ('client = Client(api_key="[secret: 38 letters and digits]", '
            'backup="[secret: 24 letters and digits]")  # prod')  # fmt: skip
    assert _evidence(doc) == [line, line]


def test_a_long_line_is_cut_to_the_secret(tmp_path):
    key = "AbCdEf123456" * 3
    (tmp_path / "page.html").write_text("w " * 3000 + f'data-key="{key}"' + " z" * 3000)
    doc = _doc(_result("page.html", 1, key))
    leaks.blank(doc, tmp_path, 10)
    (text,) = _evidence(doc)
    assert text.startswith("…") and text.endswith("…")
    assert 'data-key="[secret: 36 letters and digits]"' in text
    assert len(text) < 2 * leaks.WIDTH + 50


def test_a_line_with_a_secret_that_cant_be_found_isnt_shown(tmp_path):
    """Gitleaks decodes base64 and finds secrets in it: the value it reports isn't on the
    line as written, so the line, which holds it encoded, is never shown."""
    key, decoded = "Zx81" * 6, "secret-value-here"
    encoded = base64.b64encode(decoded.encode()).decode()
    (tmp_path / "a.env").write_text(f"TOKEN={key} ENCODED={encoded}\n")
    doc = _doc(_result("a.env", 1, key), _result("a.env", 1, decoded))
    leaks.blank(doc, tmp_path, 10)
    assert _evidence(doc) == ["[secret: 24 letters and digits]", "[secret: 17 characters]"]
    # Nor is a line outside the scanned tree, or one that isn't there.
    (tmp_path / "tree").mkdir()
    doc = _doc(_result("../a.env", 1, key), _result("gone.py", 1, key))
    leaks.blank(doc, tmp_path / "tree", 10)
    assert _evidence(doc) == ["[secret: 24 letters and digits]"] * 2


def test_a_secret_over_several_lines(tmp_path):
    pem = ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n"
           "BKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----")  # fmt: skip
    token = "glpat-" + "Ab1" * 7
    (tmp_path / "k.py").write_text(
        f'KEY = """{pem}"""\nTOKEN = "{token}"  # MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n')
    doc = _doc(_result("k.py", 1, pem, rule="private-key"), _result("k.py", 5, token))
    leaks.blank(doc, tmp_path, 10)
    # A line of the key, wherever it shows, is blanked too.
    assert _evidence(doc) == [
        'KEY = """[secret: 107 characters on 4 lines]',
        'TOKEN = "[secret: 27 characters]"  # [secret: 32 letters and digits]']


def test_a_secret_in_the_history_is_read_from_its_commit(tmp_path):
    def git(*args):
        return subprocess.run(
            ["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             *args], check=True, capture_output=True, text=True).stdout.strip()  # fmt: skip

    git("init", "-q")
    key = "Pq9" * 10
    (tmp_path / "s.py").write_text(f'TOKEN = "{key}"\n')
    git("add", "s.py")
    git("commit", "-qm", "add")
    old = git("rev-parse", "HEAD")
    (tmp_path / "s.py").write_text('TOKEN = os.environ["TOKEN"]\n')
    git("commit", "-qam", "from the environment")
    doc = _doc(_result("s.py", 1, key, commit=old))
    leaks.blank(doc, tmp_path, 30)
    assert _evidence(doc) == ['TOKEN = "[secret: 30 letters and digits]"']


def test_gitleaks_keeps_no_secret_and_its_findings_keep_their_identity(monkeypatch, tmp_path):
    tree, out = tmp_path / "tree", tmp_path / "out"
    tree.mkdir()
    out.mkdir()
    key = "Hk4" * 10
    (tree / "c.js").write_text(f'const apiKey = "{key}";\n')

    def gitleaks(cmd, *, cwd=None, timeout, env=None):
        assert "--redact" not in cmd  # the value is needed to find it on its line
        (out / "gitleaks.sarif").write_text(json.dumps(_doc(_result("c.js", 1, key))))
        return proc.Result(0, "", "")

    monkeypatch.setattr(proc, "run", gitleaks)
    ctx = ScanContext(Settings(_env_file=None), "owned", "/src", None, out, tree)
    (f,) = Gitleaks().run(ctx).findings
    assert f.evidence == 'const apiKey = "[secret: 30 letters and digits]";'
    assert key not in repr(f)
    assert not (out / "gitleaks.sarif").exists()  # the report held the value
    # The same finding, as it was kept when Gitleaks redacted the value itself.
    before = RawFinding("gitleaks", f.rule_id, f.title, f.severity, file="c.js", line=1,
                        evidence="REDACTED")  # fmt: skip
    assert findings.fingerprint(f) == findings.fingerprint(before)


def test_the_page_and_the_models_say_what_the_note_is(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'w.db'}",
                        admin_password="pw")  # fmt: skip
    client = TestClient(create_app(settings), follow_redirects=False)
    with db.SessionLocal() as session:
        t = Target(name="site", profile="owned", source="https://git.example/them/site.git")
        session.add(t)
        session.flush()
        scan = Scan(target_id=t.id, status="done", complete=True)
        session.add(scan)
        session.flush()
        f = Finding(target_id=t.id, fingerprint="1", scanner="gitleaks", rule_id="generic-api-key",
                    title="generic-api-key", severity="high", file="c.js", line=1,
                    evidence='const apiKey = "[secret: 30 letters and digits]";',
                    last_seen_scan_id=scan.id)  # fmt: skip
        session.add(f)
        session.commit()
        text, _ = ai.finding_prompt(session, f)
        assert prompts.DEFAULTS["note.blanked"] in text
        fid = f.id
    page = client.get(f"/findings/{fid}", auth=("admin", "pw")).text
    assert "The secret itself is never kept" in page


def test_other_scanners_findings_never_quote_a_secret_gitleaks_found():
    """Bandit flags a hard-coded password Gitleaks also found: its excerpt and message
    lose the value (they go to the AI's model), and the finding keeps its identity."""
    from scentry.scanners.base import ScannerRun

    secret = "-".join(["s3cr3t", "Pa55w0rd", "x9"])  # made up; built so Gitleaks skips it
    doc = {"runs": [{"results": [{"locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "app.py"},
        "region": {"startLine": 1, "snippet": {"text": secret}}}}]}]}]}  # fmt: skip
    assert leaks.values(doc) == {secret}

    def bandit():
        return RawFinding(scanner="bandit", rule_id="B105", title="hardcoded_password_string",
                          severity="low", file="app.py", line=1,
                          message=f"Possible hardcoded password: '{secret}'",
                          evidence=f'PASSWORD = "{secret}"')  # fmt: skip

    before, found = bandit(), bandit()
    runs = [ScannerRun("bandit", "ok", findings=[found]), ScannerRun("gitleaks", "ok")]
    masking.Mask({secret, "abc"}).findings(runs)
    assert secret not in found.evidence and secret not in found.message
    assert found.evidence == 'PASSWORD = "[secret: 18 characters]"'
    assert findings.fingerprint(found) == findings.fingerprint(before)
    # Nothing to blank: nothing changes.
    other = RawFinding("bandit", "B307", "eval", "medium", file="app.py", line=1,
                       message="Use of eval", evidence="eval(x)  # abc")  # fmt: skip
    masking.Mask({secret, "abc"}).findings([ScannerRun("bandit", "ok", findings=[other])])
    assert other.evidence == "eval(x)  # abc"  # too short a value isn't looked for
    assert other.fingerprint_text is None


def test_a_secret_only_in_the_git_history_is_told_apart(tmp_path):
    """A secret Gitleaks found in an older commit that the scanned files no longer hold
    is marked for the AI's model: editing the file now would change nothing."""
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "app.py").write_text('KEY = "-".join(parts)\n', encoding="utf-8")
    (tree / "still.py").write_text('KEY = "' + "Zm9v" * 6 + '"\n', encoding="utf-8")
    old = "a" * 40
    doc = _doc(_result("app.py", 1, "s3cr3t" + "Pa55" * 4, commit=old),
               _result("still.py", 1, "Zm9v" * 6, commit=old),
               _result("deleted.py", 3, "Qm9v" * 6, commit=old),
               _result("app.py", 1, "s3cr3t" + "Pa55" * 4))  # fmt: skip
    assert leaks.history_only(doc, tree) == {(old, "app.py", 1), (old, "deleted.py", 3)}
    assert leaks.history_only(doc, None) == set()
