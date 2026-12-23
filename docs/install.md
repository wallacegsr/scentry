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
- [Secrets in files](#secrets-in-files)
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

   The first start pulls the images and sets up the database: `db-setup` does that, then
   stays up without doing anything.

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
the rest of the 15 minutes; each wrong one is on the Log page. Behind a proxy, every
visitor arrives from the proxy's address, so someone guessing would lock you out too.
There, let the proxy (Authelia, Authentik, oauth2-proxy) handle sign-in:

- `SCENTRY_AUTH_MODE=proxy`.
- `SCENTRY_PROXY_USER_HEADER`: the header the proxy passes the user in (`Remote-User`).
  The proxy has to set it on every request, whatever the visitor sent under that name.
- `SCENTRY_TRUSTED_PROXIES`: the proxy's address, as the portal sees it. Whatever
  connects from there is signed in as whoever the header says, so name that one address,
  never a whole Docker network: any container on it could sign itself in.

What the portal sees the proxy as depends on where that runs:

- **In a container**, on a network it shares with the portal: give the proxy a fixed
  address there, and don't publish the portal's port to your network (keep
  `SCENTRY_BIND=127.0.0.1`). With a file of your own beside `compose.yaml`, say
  `compose.proxy.yaml`:

  ```yaml
  services:
    web:
      networks: [proxy]        # as well as its own
  networks:
    proxy: { external: true }  # your proxy's: made with a --subnet, so addresses can be fixed
  ```

  and in the proxy's own Compose file, `networks: { proxy: { ipv4_address: 172.18.0.5 } }`.
- **On the Docker host itself**: the portal sees the gateway of its own network
  (`docker network inspect scentry_frontend` shows it). Any program on that host that
  can reach the published port comes from the same address.

If the portal answers *Not from a trusted proxy*, its output says which address it saw:
`docker compose logs web`.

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

## Secrets in files

A setting's value is part of the container: `docker inspect` shows it, and so does
Portainer. Each secret can come from a file instead, named by the same setting with
`_FILE` at the end: `SCENTRY_HASS_TOKEN_FILE=/run/secrets/hass_token`. That works for
`SCENTRY_ADMIN_PASSWORD`, `SCENTRY_GIT_TOKENS`, `SCENTRY_PUBLIC_GITHUB_TOKEN`,
`SCENTRY_HASS_TOKEN`, `SCENTRY_NOTIFY_URLS`, `SCENTRY_ANTHROPIC_API_KEY`,
`SCENTRY_AI_API_KEY`, `SCENTRY_AI_2_API_KEY` and `SCENTRY_AI_3_API_KEY`. The file wins
when both are set.

[`compose.secrets.yaml`](../compose.secrets.yaml) does it with Docker secrets, each
given only to the service that uses it. Make a file for each secret you have, take the
others out of `compose.secrets.yaml`, and start the stack with both files:

```sh
mkdir -m 700 secrets                      # only you can open the folder
cat > secrets/hass_token                  # paste the token, then Enter and Ctrl+D
chmod 444 secrets/*                       # the containers read them as user 10001
docker compose -f compose.yaml -f compose.secrets.yaml up -d
```

The files can be elsewhere: `SCENTRY_SECRETS_DIR` is their folder. In Portainer, that
has to be a full path on the Docker host, and `compose.secrets.yaml` goes under
*Additional paths*. Whoever may run Docker commands on the host can still read all of
them: this keeps them out of listings, backups of settings and screenshots.

## Upgrading

Take the new `compose.yaml` and the new images together (`git pull`, then `docker compose
pull` and `docker compose up -d`; in Portainer: *Pull and redeploy*). That's also how the
scanners are updated: **System › Scanners** says when a newer one is out. `db-setup`
brings the database to the new schema while the others wait. Images are published only
after the tests pass on Postgres, but a migration changes your data in place, so back the
database up first if it matters:

```sh
docker compose exec db pg_dump -U scentry --no-privileges scentry > scentry-backup.sql
```

There's no going back to an older version on a migrated database; restore the backup
instead, into an empty database. Restoring it on a new server says that five roles
(`scentry_web` and so on) don't exist: that's fine, as `db-setup` makes them again when it
next starts (`docker compose restart db-setup`).

### From 0.8 or earlier

- **Use this version's `compose.yaml`.** It gives each service [its own account in the
  database](architecture.md#who-can-do-what-in-the-database), and settings, networks and
  limits the old one lacks. It needs these images: with `SCENTRY_VERSION=0.8.2` the stack
  doesn't start. New images with an old `compose.yaml` do work (an auto-updater does just
  that), but every service still signs in as the database's owner, and the runner says so
  in the log.
- **`docker compose ps` shows one more container**, `db-setup`, and there are five more
  small volumes, `account-…`. They hold passwords made on the spot: a lost one is made
  again, so there's nothing to back up.
- **The first start blanks passwords** in findings, reports and AI answers kept from
  before Scentry did so in each scan.
- **Private repositories** are checked for vulnerable dependencies without asking osv.dev
  about them ([what that changes](scanning.md#dependencies-of-private-code)): the first
  scan of each can mark findings fixed that came from versions deps.dev worked out.

## Settings

Everything is an environment variable; [`.env.example`](../.env.example) lists them
with comments.

| Need | Setting |
|---|---|
| Private repositories | `SCENTRY_GIT_TOKENS={"github.com":"<read-only token>"}`: a fine-grained token with read access to those repositories' contents only |
| Self-hosted Gitea / GitLab | The same, keyed by your host, plus `SCENTRY_EXTRA_ALLOWED_DOMAINS` |
| Single sign-on | `SCENTRY_AUTH_MODE=proxy` with `SCENTRY_TRUSTED_PROXIES`: [Opening it to your network](#opening-it-to-your-network) |
| Secrets out of the containers' settings | `SCENTRY_…_FILE`: [Secrets in files](#secrets-in-files) |
| Fewer scanners | [**System › Scanners**](scanning.md#turning-a-scanner-off) in the portal; `SCENTRY_DISABLED_SCANNERS=["bandit"]` for Home Assistant apps too |
| How often to look for newer scanners | `SCENTRY_SCANNER_CHECK_HOURS` (24; 0: only when you ask) |
| What osv.dev hears of your dependencies | `SCENTRY_OSV_OFFLINE` (`private`; `always`, `never`): [Dependencies of private code](scanning.md#dependencies-of-private-code) |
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
  target's latest scan of each version and any scan a finding points to. Findings fixed
  longer ago than that go as well, with their code and AI answers, and so does an earlier
  answer kept beside a model's newer one. Open and suppressed findings stay.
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
