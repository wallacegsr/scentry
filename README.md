<div align="center">

<img src="src/scentry/web/static/icon.svg" width="112" height="112" alt="">

<h1>Scentry</h1>

<p>
<strong>A self-hosted security scanning portal for your code and your Home Assistant.</strong><br>
It grades your repositories, checks each integration before you install it,<br>
and keeps track of what was found, fixed and suppressed.
</p>

<p>
<a href="https://github.com/wallacegsr/scentry/tags"><img src="https://img.shields.io/github/v/tag/wallacegsr/scentry?sort=semver&label=version" alt="Latest version"></a>
<a href="https://github.com/wallacegsr/scentry/actions/workflows/images.yml"><img src="https://github.com/wallacegsr/scentry/actions/workflows/images.yml/badge.svg?branch=main" alt="Images"></a>
</p>

<h3>
<a href="docs/install.md">Install</a> ·
<a href="docs/home-assistant.md">Home Assistant</a> ·
<a href="docs/scanning.md">Scanning</a> ·
<a href="docs/portal.md">The portal</a> ·
<a href="#documentation">Docs</a>
</h3>

</div>

![The overview: the Home Assistant sync, a card for each kind of target with its grades, and the targets that need a look](docs/images/overview.png)

## What it does

One pipeline, run as a Docker stack, answers two different questions:

| | **Repository** | **HA integration** |
|---|---|---|
| Question | Is my code vulnerable? Is this project I run safe? | Is this stranger's code safe to install? |
| Target | Any Git repository: yours, or someone else's | A Home Assistant integration or card (`owner/repo`) |
| Result | Grade A–F from open findings | Barkley's Threat and Exposure readings for that version |
| Findings | Tracked across scans: open, fixed, suppressed | Listed per scan |

A repository that contains a Home Assistant integration gets both: the general scanners
and the Home Assistant checks. Connected to Home Assistant, Scentry scans everything its
Marketplace (HACS) installs, and each update before you install it.

> **Status: early.** The pipeline, the portal and the stack work end to end, but it is
> young and lightly used. A clean scan means the scanners found nothing, not that the
> code is safe.

<table>
  <tr>
    <td><img src="docs/images/app-data.png" alt="An integration's page: where its data can go"></td>
    <td><img src="docs/images/repository.png" alt="A repository's page, with its grade worked out"></td>
  </tr>
  <tr>
    <td align="center">Where an integration's data can go</td>
    <td align="center">A repository's grade, worked out</td>
  </tr>
</table>

## What runs

| Scanner | Looks for | Runs on |
|---|---|---|
| [Semgrep](https://semgrep.dev) | Insecure code patterns, most languages | Repositories |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets, through the whole git history | Repositories |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Known-vulnerable dependencies | Repositories |
| [Trivy](https://trivy.dev) | Dockerfile, compose, Kubernetes, Terraform misconfiguration | Repositories |
| [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions workflow weaknesses | Repositories with workflows |
| [Bandit](https://bandit.readthedocs.io) | Python-specific issues | Repositories with Python |
| [Ruff](https://docs.astral.sh/ruff/) | Bugs in Python code, not style | Repositories with Python, [once it's turned on](docs/scanning.md#optional-scanners) |
| [Barkley](https://github.com/ha-barkley/ha-barkley) | Home Assistant: token exfiltration, dependencies resolved as HA installs them, malware heuristics, undeclared hosts, release and publisher history | HA integrations; a repository that holds one |

- **Nothing scanned is ever run, built or installed.** The scanners run in a locked-down
  container that can reach only an allowlist of hosts, never your network.
- **A scan where a scanner didn't finish is marked incomplete** and can't get the top
  grade.
- **A repository can't hide code from the scanners**: its ignore files and inline
  ignore comments aren't honoured. Suppress a finding in the portal instead, with a
  reason and a review date.

[How scanning works](docs/scanning.md) has the grading, when repositories are scanned,
and the rest.

## Getting started

You need Docker with Compose, about 3 GB of disk for the images, and 4 GB of memory for
the runner while a scan runs.

```sh
git clone https://github.com/wallacegsr/scentry.git && cd scentry
cp .env.example .env      # set POSTGRES_PASSWORD and SCENTRY_ADMIN_PASSWORD
docker compose up -d
```

Open <http://127.0.0.1:8080> and sign in as `admin`. The images are published to
`ghcr.io/wallacegsr/scentry-{web,runner,egress}` for amd64 and arm64, and signed.

The portal speaks plain HTTP and listens on `127.0.0.1`: put it behind your reverse
proxy for TLS before opening it to your network. [Installing Scentry](docs/install.md)
walks through Docker Compose and Portainer, signing in, upgrading and the settings.

Optional, each in a container of its own that holds only its own secret:

- **Home Assistant**: set `SCENTRY_HASS_URL` and `SCENTRY_HASS_TOKEN` to scan what the
  Marketplace installs and offers. [Connecting Home Assistant](docs/home-assistant.md#connecting-home-assistant)
- **Notifications**: set `SCENTRY_NOTIFY_URLS` to any [Apprise](https://github.com/caronc/apprise/wiki)
  URL (ntfy, Gotify, Discord, e-mail, Home Assistant…). [Notifications](docs/notifications.md)
- **AI explanations**: Claude, a local model on Ollama or llama.cpp, or any
  OpenAI-compatible API, up to three at once, on request, with prompts you can edit.
  [AI explanations](docs/ai.md)

## Documentation

- [Installing Scentry](docs/install.md): Docker Compose and Portainer walkthroughs,
  checking image signatures, passwords, upgrading, settings
- [Home Assistant](docs/home-assistant.md): connecting it, searching the Marketplace,
  Threat and Exposure, where an app's data can go, updates and new advisories
- [How scanning works](docs/scanning.md): the scanners, the rules they follow, grading,
  when repositories are scanned
- [The portal](docs/portal.md): finding your way around, suppressing findings, sharing a
  finding, the log
- [Notifications](docs/notifications.md): what gets a message, and when
- [AI explanations](docs/ai.md): choosing a model, more than one model, suggested
  suppressions, limits, text planted in scanned code, which local model
- [How the stack is put together](docs/architecture.md): the services, what each one can
  reach, and what's pinned in the images
- [Development](docs/development.md): running it from source, adding a scanner,
  migrations

## Credits

The Home Assistant checks are [Barkley](https://github.com/ha-barkley/ha-barkley)
(MIT), used unmodified: through its command line, and for the advisory re-check and the
plain words (which have no command) its own `recheck` function and its panel's
explanations, run by its own Python. An app's page, its cards and its diagram follow
Barkley's own panel.
