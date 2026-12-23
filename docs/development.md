# Development

```sh
uv sync --extra dev                                  # from uv.lock, into .venv
.venv/bin/pytest
SCENTRY_ADMIN_PASSWORD=dev .venv/bin/scentry web      # sqlite, http://127.0.0.1:8080
.venv/bin/scentry worker                             # scanners must be on PATH
.venv/bin/scentry hass-sync                          # with SCENTRY_HASS_URL/_TOKEN
.venv/bin/scentry notify                             # with SCENTRY_NOTIFY_URLS
.venv/bin/scentry ai                                 # with SCENTRY_ANTHROPIC_API_KEY
```

**Adding a scanner** takes one class, one line and the tool:

1. The class goes in [`src/scentry/scanners/tools.py`](../src/scentry/scanners/tools.py).
   Subclass `SarifScanner` for a tool that writes SARIF, and give it `command()`. For any
   other report, subclass `ToolScanner` and give it `read()` as well, which turns the
   report's text into `RawFinding`s.
   - `info` describes it, for the Scanners page and the check for newer versions.
     `optional=True` there ships it switched off.
   - `kind` is what it finds: `"security"`, `"bug"` or `"quality"`
     ([what each costs](scanning.md#security-bugs-and-code-quality)).
   - `rate()` sets a finding's severity or kind by its rule. A linter needs one: its
     findings come out medium at most, as it calls nearly everything an error.
   - Switch off what a repository can use to hide code from it: its config and ignore
     files, and inline comments.
2. Add it to `PROFILE_SCANNERS` in
   [`src/scentry/scanners/__init__.py`](../src/scentry/scanners/__init__.py).
3. Install the tool: a release binary in the `tools` stage of `docker/Dockerfile`, and in
   `BINARIES` in `docker/update_scanners.py`, so it's kept current; a Python tool as a new
   `docker/tools/<name>/pyproject.toml` (copy one), locked with
   `docker/tools/lock.sh <name>`.
4. Give the sample in `docker/try_scanners.py` something for it to find. That runs every
   scanner, the optional ones too, before a new version is proposed.

**Removing one** is the reverse. Its open findings are suppressed when the runner starts.

**Updating the scanners** is done by pull requests: Dependabot's for the Python ones, and
the `scanner updates` workflow's for osv-scanner, Trivy, Gitleaks and Barkley. That one
needs **Allow GitHub Actions to create and approve pull requests** in the repository's
Settings › Actions › General; without it, it pushes the branch `scanner-updates` and fails
with a link to open the pull request yourself. Close one without merging and those
versions aren't proposed again. `python3 docker/update_scanners.py` (Python 3.11 or newer)
does the same to your working copy.

When `scanner updates` fails with *Scentry can't use them as they are*, a new version has
changed its report or its options, and the lines above say which. Nothing is proposed
until Scentry is changed to read it. To try the scanners of an image yourself, with Docker:

```bash
docker build --target runner -t scentry-try -f docker/Dockerfile .
docker run --rm -v "$PWD/docker/try_scanners.py:/try_scanners.py:ro" scentry-try \
  python -I /try_scanners.py
```

**Changing a Python scanner's version by hand:** edit its pin in `docker/tools/<name>/pyproject.toml`,
then `docker/tools/lock.sh <name>` (it locks in a Linux container with Docker, as the
image is built); CI fails if a lock is out of date.

**Changing what the AI's models are told:** the texts are in
[`src/scentry/prompts.py`](../src/scentry/prompts.py). A portal where one has been changed
keeps its own, and says that Scentry's has changed since.

**Changing dependencies:** edit `pyproject.toml`, then `uv lock`; CI fails if `uv.lock`
is out of date. (`pip install -e ".[dev]"` works too, without the lock.)

**Changing the database:** edit `src/scentry/models.py`, then
`.venv/bin/scentry new-migration "what changed"` writes a migration to
`src/scentry/migrations/versions/`. Read it before committing: it can't tell a renamed
column from a dropped and added one. The tests fail while a model change has no
migration; set `SCENTRY_TEST_POSTGRES` to an empty scratch database to run them on
Postgres too, as CI does. A service that starts to use another table or column needs the
right to: add it to `RIGHTS` in [`accounts.py`](../src/scentry/accounts.py).

**Changing the images or `compose.yaml`:** `docker/try_stack.sh` brings the stack up over
the last release's and checks it, as CI does. It keeps clear of a stack already running on
the same machine.

**The screenshots** in [`images/`](images/) are of a local portal with made-up apps and
repositories, scanned by the real Barkley, Semgrep and Bandit, taken with headless
Chrome at 1280 pixels wide.
