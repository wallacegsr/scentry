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

**Adding a scanner:** subclass `SarifScanner` in
[`src/scentry/scanners/tools.py`](../src/scentry/scanners/tools.py) (a command that
writes SARIF is all it takes), add it to `PROFILE_SCANNERS`, and install the tool: a
release binary in the `tools` stage of `docker/Dockerfile`, a Python tool as a new
`docker/tools/<name>/pyproject.toml` (copy one) locked with
`docker/tools/lock.sh <name>`.

**Changing a scanner's version:** edit its pin in `docker/tools/<name>/pyproject.toml`,
then `docker/tools/lock.sh <name>` (it locks in a Linux container with Docker, as the
image is built); CI fails if a lock is out of date.

**Changing dependencies:** edit `pyproject.toml`, then `uv lock`; CI fails if `uv.lock`
is out of date. (`pip install -e ".[dev]"` works too, without the lock.)

**Changing the database:** edit `src/scentry/models.py`, then
`.venv/bin/scentry new-migration "what changed"` writes a migration to
`src/scentry/migrations/versions/`. Read it before committing: it can't tell a renamed
column from a dropped and added one. The tests fail while a model change has no
migration; set `SCENTRY_TEST_POSTGRES` to an empty scratch database to run them on
Postgres too, as CI does.

**The screenshots** in [`images/`](images/) are of a local portal with made-up apps and
repositories, scanned by the real Barkley, Semgrep and Bandit, taken with headless
Chrome at 1280 pixels wide.
