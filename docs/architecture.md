# How the stack is put together

```
            ┌────────┐      ┌──────┐
 browser ──▶│  web   │─────▶│  db  │
            └────────┘      └──────┘
                               ▲
            ┌────────┐         │        ┌────────┐
            │ runner │─────────┘        │ egress │──▶ allowlisted hosts, port 443
            │        │─────────────────▶│gateway │
            └────────┘                  └────────┘
            ┌──────────┐
 your HA ◀──│hass-sync │──▶ db       (optional: reads what HACS has installed)
            └──────────┘
            ┌──────────┐
 ntfy etc ◀─│  notify  │──▶ db       (optional: announces results)
            └──────────┘
            ┌──────────┐
 a model  ◀─│    ai    │──▶ db       (optional: explanations, when asked)
            └──────────┘
```

## The services

- **web** serves the portal. It never touches scanned code and holds no tokens. Pages
  are server-rendered with no JavaScript, and the content security policy allows no
  scripts (nor inline styles), because they display text taken from scanned code.
  Sorting and search are links and forms; pop-ups are the browser's own popovers.
- **runner** takes scans from the queue (the `scans` table, so a restart loses
  nothing). All scanners are baked into its image and run as child processes with a
  scrubbed environment: no tokens, no database URL. The runner makes itself
  non-dumpable, so a scanner (same user) can't read those from its `/proc` entries
  either. It has no Docker socket, runs as a non-root user with a read-only root
  filesystem and no capabilities, and keeps scanned code (and the scanners' temporary
  files) on a non-executable in-memory filesystem. What a subverted scanner could still
  do is what the runner can: write to the database, and reach the allowlisted hosts.
- **egress** is the runner's only route out, and its DNS server. Names on the
  allowlist ([`docker/egress/allowlist.txt`](../docker/egress/allowlist.txt)) resolve to
  the gateway, which reads the server name from the TLS hello (it decrypts nothing) and
  passes the connection on only if that name is allowed, on port 443. Everything else
  doesn't resolve or isn't routable, so the runner can't reach your LAN. No tool needs
  proxy settings.
- **hass-sync** (optional) follows Home Assistant's installed list and queues scans.
  It is the only container with the HA token, and it never touches scanned code.
- **notify** (optional) sends the digests. It is the only container with the
  notification URLs, and it never touches scanned code.
- **ai** (optional) answers requests for explanations through the model you set up:
  Claude, Ollama, llama.cpp, or an OpenAI-compatible server. It is the only container
  with that key or address, and it never touches scanned code: it sends what the
  scanners recorded, from the database.
- **db** is Postgres. SQLite works too (`SCENTRY_DATABASE_URL`), for development.

## What goes into the images

Everything is pinned:

- Scentry's own Python dependencies, from `uv.lock`: exact versions, every file
  checked against its recorded hash.
- Every scanner's version. The release binaries (osv-scanner, Trivy) are in
  `docker/Dockerfile`, each checked against a sha256. Gitleaks is built there from
  its release commit with a current Go, because its own binaries are built with an
  old one. The Python ones (Semgrep, Bandit, zizmor, Ruff, Barkley) are
  in `docker/tools/<name>/`, each with a `uv.lock` that pins everything it needs, every
  file checked against its recorded hash, and each in its own environment. They install
  from wheels only, except Barkley, which isn't on PyPI: it is built from an exact
  commit, with a locked build backend. They run on Python 3.13, as Scentry does, except
  Barkley, which needs 3.14: the runner image has the official 3.14 interpreter beside
  3.13 for it, and each tool's `requires-python` says which one it gets.
- The base images, by digest. The GitHub Actions that build them, by commit.

Updates come as pull requests, once a release is a week old (uv's `exclude-newer` holds
the locks to the same, except for the Anthropic SDK), and the tests run on each before
anything is published:

- **Dependabot** looks for new versions of the Python scanners every weekday, and of
  Scentry's own dependencies, the base images and the GitHub Actions every week.
- **[`scanner-updates.yml`](../.github/workflows/scanner-updates.yml)** does the scanners
  Dependabot can't, every night: osv-scanner, Trivy, Gitleaks and Barkley. It writes down
  a binary's sha256 only when the file, the publisher's checksums and GitHub's record of
  it agree. Before it opens the pull request, it builds the runner's image and scans a
  small made-up project with it
  ([`docker/try_scanners.py`](../docker/try_scanners.py)): a version whose report Scentry
  can't read stops there. The job that downloads, builds and tries them can only read the
  repository; the one that opens the pull request runs nothing it downloaded, and can
  change only the pins.

Any other pull request that changes the scanners, such as Dependabot's, gets the same
trial in [`images.yml`](../.github/workflows/images.yml).

Each published image is signed and carries a build provenance attestation:
[checking one](install.md#checking-an-images-signature).
