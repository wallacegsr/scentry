# How the stack is put together

```
            ┌────────┐      ┌──────┐      ┌──────────┐
 browser ──▶│  web   │─────▶│  db  │◀─────│ db-setup │
            └────────┘      └──────┘      └──────────┘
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
  scrubbed environment: no tokens. The runner makes itself
  non-dumpable, so a scanner (same user) can't read those from its `/proc` entries
  either. It has no Docker socket, runs as a non-root user with a read-only root
  filesystem and no capabilities, and keeps scanned code (and the scanners' temporary
  files) on a non-executable in-memory filesystem. Each scanner gets an empty home folder,
  Git reads no settings files, and whatever a scanner started is stopped when it ends: if
  something can't be, the scan fails and the runner starts afresh. The scanners' caches
  are kept from one scan to the next. Of the other containers, the runner shares a network
  only with the database and the gateway. It tells the portal it's up every half minute,
  also during a scan: when it stops, the System page says so, and every page does while
  scans wait for it.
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
- **db-setup** brings the database to the version's schema and gives each service its
  account there, then sleeps. The others wait for it.

Every container has a read-only root filesystem, no capabilities, no way to gain
privileges, and a limit on its memory and processes.

## Who can do what in the database

Only db and db-setup have `POSTGRES_PASSWORD`, the owner's. Every other service signs in
as itself (`scentry_web`, `scentry_runner`...), with a password db-setup made up and left
in a volume only that service has. An account can do what its service does and no more
([`accounts.py`](../src/scentry/accounts.py) lists it, table by table):

- **web** reads and changes everything: it's where you do.
- **runner** writes scans and findings. It can't read the portal's password hash or your
  prompts, nor add or remove a repository.
- **hass-sync** adds Home Assistant's apps and queues scans; it doesn't see findings.
- **notify** and **ai** read results and write only what's their own.

Each can add its own lines to the log. Only web can read them or take any away, so a
service that was taken over can't hide what it did or speak for another.

A scanner that hostile code took over runs as the runner's user, and could find the
runner's password. The account allows three connections, and the runner keeps all three
open as long as it runs, so Postgres turns a fourth away. What such a scanner can still do
is spoil its own scan's results and the scanners' caches, and reach the allowlisted hosts.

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
trial in [`images.yml`](../.github/workflows/images.yml). That workflow also brings the
whole stack up over the last release's ([`docker/try_stack.sh`](../docker/try_stack.sh))
and checks that it scans and that its services are apart, before it publishes anything.

Each published image is signed and carries a build provenance attestation:
[checking one](install.md#checking-an-images-signature).
