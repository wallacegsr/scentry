# Installing Scentry

Scentry runs as a Docker Compose stack. You need:

- Docker with Compose (or Portainer, which runs Compose for you);
- about 3 GB of disk for the images;
- 4 GB of memory for the runner while a scan runs.

The images are built by this repository's GitHub Actions and published to
`ghcr.io/wallacegsr/scentry-{web,runner,egress}`, for amd64 and arm64.

- [With Docker Compose](#with-docker-compose)
- [With Portainer](#with-portainer)
- [Building the images yourself](#building-the-images-yourself)
- [Checking an image's signature](#checking-an-images-signature)
- [Opening it to your network](#opening-it-to-your-network)
- [Passwords](#passwords)
- [Upgrading](#upgrading)
- [Settings](#settings)

## With Docker Compose

1. Get the compose file and the example settings:

   ```sh
   git clone https://github.com/wallacegsr/scentry.git
   cd scentry
   cp .env.example .env
   ```

2. Edit `.env` and set two passwords:

   - `POSTGRES_PASSWORD`: the database's. Letters and digits only (it goes into a URL):
     `openssl rand -hex 24` makes one.
   - `SCENTRY_ADMIN_PASSWORD`: the first password for signing in to the portal.

   Everything else can stay as it is for now. `.env.example` explains each setting.

3. Start the stack:

   ```sh
   docker compose up -d
   ```

   The first start pulls the images and sets up the database.

4. Open <http://127.0.0.1:8080> and sign in as `admin` with
   `SCENTRY_ADMIN_PASSWORD`.

5. Add a target: **Repositories → Mine → Add a target** for a Git repository, or
   [connect Home Assistant](home-assistant.md#connecting-home-assistant) to scan what
   its Marketplace (HACS) installs.

`latest` is the newest build of `main`. To run a release instead, set
`SCENTRY_VERSION` to it (`0.4.2`, say) in `.env`. That also stops something like
Watchtower from updating the stack each time `main` changes.

## With Portainer

1. **Stacks → Add stack.** Give it a name, `scentry` say. The name decides the
   volumes' names, so keep it when you redeploy.
2. Under **Build method**, choose **Repository**:
   - Repository URL: `https://github.com/wallacegsr/scentry`
   - Repository reference: `refs/heads/main`, or a release tag such as
     `refs/tags/v0.4.2`
   - Compose path: `compose.yaml`
3. Under **Environment variables**, add `POSTGRES_PASSWORD` and
   `SCENTRY_ADMIN_PASSWORD` (as in step 2 above), and any others from
   [`.env.example`](../.env.example). Or write your settings in a `.env` file and use
   *Load variables from .env file*.
4. **Deploy the stack.** Open `http://<the Docker host>:8080` and sign in as `admin`.
   For that address to work from another computer, set `SCENTRY_BIND=0.0.0.0` first (read
   [Opening it to your network](#opening-it-to-your-network)).

The web container is named after the stack, `<stack>-web-1`. Its *Console* opens the
shell that [`scentry reset-password`](#passwords) runs in.

## Building the images yourself

```sh
docker compose -f compose.yaml -f compose.build.yaml up -d --build
```

## Checking an image's signature

Each image is signed with [cosign](https://docs.sigstore.dev/cosign/) (keyless: the
signature is bound to this repository's workflow, so there's no key to steal) and
carries a build provenance attestation. To check one before you run it:

```sh
cosign verify ghcr.io/wallacegsr/scentry-runner:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/wallacegsr/scentry/\.github/workflows/images\.yml@refs/(heads/main|tags/v.+)$'
gh attestation verify oci://ghcr.io/wallacegsr/scentry-runner:latest -R wallacegsr/scentry
```

Docker, Portainer and Watchtower don't check signatures themselves.

## Opening it to your network

The portal speaks plain HTTP and listens on `127.0.0.1` by default
(`SCENTRY_BIND`, `SCENTRY_PORT`). Put it behind your reverse proxy for TLS before
opening it to your network; with the proxy on the same host, keep `127.0.0.1`.
`SCENTRY_BIND=0.0.0.0` exposes it to your network over plain HTTP.

After 20 wrong passwords in 15 minutes from one address, that address is refused for
the rest of the 15 minutes. Behind a proxy, every visitor arrives from the proxy's
address, so someone guessing would lock you out too. There, use
`SCENTRY_AUTH_MODE=proxy` with `SCENTRY_TRUSTED_PROXIES`, and let the proxy (Authelia,
Authentik, oauth2-proxy) handle sign-in. It passes the user in the
`SCENTRY_PROXY_USER_HEADER` header (`Remote-User`).

## Passwords

`SCENTRY_ADMIN_PASSWORD` is the first password. **System → Sign-in → Change the
password** sets another (the current one first, then at least 12 characters), kept in
the database as a scrypt hash. From then on the `.env` one no longer signs in and can be
removed. Each browser signed in with the old one asks for the new one.

There's no reset by e-mail: whoever runs the server sets a new password in the web
container, where the database's address is. Open a shell there with
`docker exec -it scentry-web-1 sh` (in Portainer, the container's *Console*), then:

```sh
scentry reset-password             # type a new one twice
scentry reset-password --generate  # or have one made up, shown once
scentry reset-password --use-env   # or go back to SCENTRY_ADMIN_PASSWORD
```

Each of these, and each change in the portal, is noted on the Log page.

## Upgrading

Pull the new images (in Portainer: *Pull and redeploy*). That's also how the scanners are
updated: **System › Scanners** says when a newer one is out. Each service brings the
database to the new schema when it starts; the first one to start does it while the
others wait. Images are published only after the tests pass on Postgres, but a
migration changes your data in place, so back the database up first if it matters:

```sh
docker compose exec db pg_dump -U scentry scentry > scentry-backup.sql
```

There's no going back to an older version on a migrated database; restore the backup
instead.

## Settings

Everything is an environment variable; [`.env.example`](../.env.example) lists them
with comments.

| Need | Setting |
|---|---|
| Private repositories | `SCENTRY_GIT_TOKENS={"github.com":"<read-only token>"}`: a fine-grained token with read access to those repositories' contents only |
| Self-hosted Gitea / GitLab | The same, keyed by your host, plus `SCENTRY_EXTRA_ALLOWED_DOMAINS` |
| Single sign-on | `SCENTRY_AUTH_MODE=proxy` with `SCENTRY_TRUSTED_PROXIES` |
| Fewer scanners | [**System › Scanners**](scanning.md#turning-a-scanner-off) in the portal; `SCENTRY_DISABLED_SCANNERS=["bandit"]` for Home Assistant apps too |
| How often to look for newer scanners | `SCENTRY_SCANNER_CHECK_HOURS` (24; 0: only when you ask) |
| Smaller box | `SCENTRY_RUNNER_MEMORY`, `SCENTRY_WORK_SIZE` (room for one scan's code and the scanners' temporary files: keep 1g) |
| A longer or shorter log | `SCENTRY_LOG_DAYS` (14) |
| Clear out old scans | `SCENTRY_KEEP_DAYS` (0: keep everything): [What is kept](#what-is-kept) |
| Subnet clash with `172.30.255.0/28` | `SCENTRY_EGRESS_SUBNET` and `SCENTRY_EGRESS_IP` |
| Scan what Home Assistant has installed | `SCENTRY_HASS_URL` and `SCENTRY_HASS_TOKEN`: [Home Assistant](home-assistant.md) |
| Notifications | `SCENTRY_NOTIFY_URLS`: [Notifications](notifications.md) |
| AI explanations (Claude, Ollama, llama.cpp, OpenAI-compatible) | `SCENTRY_AI_PROVIDER` and its settings: [AI explanations](ai.md) |

## What is kept

Scentry's database holds every finding with its excerpt of code, each scan, and what
the AI's models answered. So:

- **Backups** of the Postgres volume hold all of that: keep them as private as the
  code scanned.
- **Old scans** are kept for good unless `SCENTRY_KEEP_DAYS` says otherwise. Then the
  runner removes older scans with their AI reviews every few hours, but keeps each
  target's latest scan of each version and any scan a finding points to. An earlier
  answer kept beside a model's newer one goes too.
- **A removed target** takes its scans, findings, AI answers and suppressions with it.
- **Exports** say at their top what they hold. One with AI answers holds them too.
- **The containers' output** gets each log message's first line only. The rest (what
  a model's server sent back, an answer that couldn't be used: text from scanned
  code) is on the Log page, kept `SCENTRY_LOG_DAYS` days. `SCENTRY_LOG_CONSOLE_DETAILS=true`
  prints it to the output as well, which matters if that output is collected or sent
  on.
- **API keys** for hosted models are best made for Scentry alone, and replaced if the
  host is ever exposed. A model's daily limit caps what a leaked key could spend here.
- **The runner** parses untrusted code. Keep it on the restricted network the
  Compose file gives it; it never runs what it scans.
