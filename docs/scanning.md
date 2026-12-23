# How scanning works

- [The scanners](#the-scanners)
- [Turning a scanner off](#turning-a-scanner-off)
- [Optional scanners](#optional-scanners)
- [Newer versions of the scanners](#newer-versions-of-the-scanners)
- [Dependencies of private code](#dependencies-of-private-code)
- [Rules that hold everywhere](#rules-that-hold-everywhere)
- [How a repository is graded](#how-a-repository-is-graded)
- [Security, bugs and code quality](#security-bugs-and-code-quality)
- [When a repository is scanned](#when-a-repository-is-scanned)
- [Repositories too big to clone](#repositories-too-big-to-clone)

## The scanners

| Scanner | Looks for | Runs on |
|---|---|---|
| [Semgrep](https://semgrep.dev) | Insecure code patterns, most languages | Repositories |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets, through the whole git history ([values never kept](#rules-that-hold-everywhere); the latest commit only for a repository too big to clone whole) | Repositories |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Known-vulnerable dependencies | Repositories |
| [Trivy](https://trivy.dev) | Dockerfile, compose, Kubernetes, Terraform misconfiguration | Repositories |
| [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions workflow weaknesses | Repositories with workflows |
| [Bandit](https://bandit.readthedocs.io) | Python-specific issues | Repositories with Python |
| [Ruff](https://docs.astral.sh/ruff/) | [Bugs in Python code](#ruff), not style | Repositories with Python, once it's turned on |
| [Barkley](https://github.com/ha-barkley/ha-barkley) | Home Assistant: token exfiltration, dependencies resolved as HA installs them, malware heuristics, undeclared hosts, release and publisher history | HA integrations; a repository that holds one |

A repository that contains a Home Assistant integration gets both: the general
scanners and the Home Assistant checks.

Two of Bandit's rules are skipped, as they say nothing about security: B101 (`assert`,
which every test uses) and B404 (importing `subprocess`: the calls that matter are
reported on their own). Where Bandit points at a call that spans a few lines, the
finding keeps all of it (up to six), not just its first line.

## Turning a scanner off

**System › Scanners** lists the scanners, with a switch for each. One turned off no
longer runs on any repository, and its open findings there are suppressed as *scanner
turned off*, since nothing would say when they're fixed. Turned on again, it runs at each
repository's next scan and those findings open again, unless something else holds them (a
rule turned off, say). Home Assistant apps are always scanned with Barkley, their only
scanner.

Think twice about Gitleaks: it also finds the secrets that are blanked in the other
scanners' findings. With it off, only the ones a name gives away are (`password = "…"`,
an `API_KEY`): any other a finding quotes is kept there as it is, and goes to the AI's
model with it.

`SCENTRY_DISABLED_SCANNERS` in the settings turns one off everywhere, apps included. The
page shows that, and can't undo it. To quiet one noisy rule rather than a whole scanner,
[turn the rule off](portal.md#findings-and-suppressing-them).

The scanners to choose from are the ones built into the image.
[Adding another](development.md) is a change to Scentry.

## Optional scanners

A scanner can come with Scentry switched off, marked **optional** on the Scanners page,
for what not everyone wants. [Ruff](#ruff) is the only one today. Until you turn one on it
isn't run, scans don't list it, and they're complete without it. Once on, it runs at each
repository's next scan, like the others, and its first results there are
[announced as one line](notifications.md#whats-announced-of-a-repository) rather than as
so many new findings. Turned off again, it goes as any scanner does.

### Ruff

Ruff reads Python for bugs: names that don't exist, formatting that fails, a default list
shared between calls, a background task that can vanish half done, a slow call that
holds up everything else in async code. They count as [bugs](#security-bugs-and-code-quality),
so they cost a quarter of what a security problem does, and you're only notified of them if
you ask.

It has about a thousand rules, most of them about style. Scentry asks for 140, and
gives each a severity, as Ruff calls everything an error:

- **High:** the code fails when it's reached, or the file doesn't load.
- **Medium:** it does something other than it says, or stalls async code.
- **Low:** usually harmless, now and then a slip, such as a variable that's never used.

In tests, three checks are left out that mean little there: names defined again (pytest's
fixtures do that), slow calls in async code, and expressions that do nothing. A name that's
undefined all through a file is one finding for that file, and so is a file that isn't
valid Python, such as a template. Code is read as the newest Python. Installed packages
kept in a repository (`node_modules`, `site-packages`, `.venv`...) and notebooks aren't
read.

It isn't run on Home Assistant apps, which are Barkley's. To check one, add its repository
as a target.

### When a scanner goes away

If a later version of Scentry no longer has a scanner, its open findings in your
repositories are suppressed as *scanner removed* when the runner starts, as nothing would
say when they're fixed. They open again if a version brings it back.

## Newer versions of the scanners

What a scanner finds comes from its version, and for some from data fetched as it runs:

| Scanner | Its rules or data |
|---|---|
| Semgrep | Rules from semgrep.dev, for each scan |
| OSV-Scanner, Barkley | Advisories from osv.dev, for each scan (for a [private repository](#dependencies-of-private-code), OSV-Scanner's are up to a day old) |
| Trivy | Its checks, downloaded again as they get old |
| Gitleaks, zizmor, Bandit, Ruff, and Barkley's own checks | Part of the version |

So advisories and Semgrep's rules are always current, and the rest is as new as the
scanner. The **Scanners** page shows the version of each in your runner and the newest
released. The runner asks GitHub and PyPI for that once a day, when no scan is waiting
(`SCENTRY_SCANNER_CHECK_HOURS`, 24; 0 for never), or when you press **Check now**. It
sends nothing about you or what you scan.

It only looks. The scanners are part of the image, which is read-only, signed and tested
as a whole, so a newer one comes with a newer image: every night GitHub looks for
releases that are at least a week old, scans a sample with them to see that Scentry still
reads what they say, and opens a pull request with their versions and hashes. The tests
run on it, and merging it builds the images. Then
[pull them](install.md#upgrading). The week is for safety: a hijacked release is usually
found and pulled by then.

## Dependencies of private code

To say whether a dependency has a known vulnerability, OSV-Scanner asks osv.dev about each
one, by name and version. For a repository that is private, or that Scentry doesn't know to
be public (your own Git server's, a local folder), that would tell osv.dev what your code
is built with, internal packages' names included. So it downloads osv.dev's advisories
instead and compares them on your server: whole files, one for each language the
repository uses, once a day at most (225 MB for npm, 40 MB for Python, less for others).

That leaves out one thing. For a manifest without a lockfile, such as a `requirements.txt`
that names only what you use yourself, OSV-Scanner otherwise asks deps.dev what those
packages need in turn. For private code it checks what the file names and no more: commit
a lockfile to have the rest checked too.

`SCENTRY_OSV_OFFLINE` changes whose dependencies are compared here: `private` (the
default), `always`, or `never`.

A private repository that holds a Home Assistant integration is also read by Barkley,
which does ask PyPI and osv.dev about the packages the integration requires, and GitHub
about Home Assistant's own. Turn Barkley off under **System › Scanners** if those are
private too.

When the advisories can't be had, from osv.dev or as a file, the scan is marked incomplete
and nothing found before counts as fixed.

## Rules that hold everywhere

- **Nothing scanned is ever run, built or installed.**
- **A scan with a missing, failed or timed-out scanner is marked incomplete** and
  can't get the top grade. So is one where a scanner ran but some of its own checks
  didn't (Barkley's, each listed in its report). The scan's page says what didn't
  finish and why, and so does the log.
- **A repository can't hide code from the scanners.** In-repo ignore and config files
  (in any folder, for the scanners that read them there) and inline `nosemgrep`,
  `nosec`, `gitleaks:allow`, `noqa` and zizmor ignore comments aren't honoured, and zizmor
  and Ruff read files a `.gitignore` lists, unless you switch that on
  (`SCENTRY_HONOR_REPO_IGNORES`). Trivy's inline `trivy:ignore` comments are the
  exception: it has no switch for them. Suppress a finding in the portal instead: it
  needs a reason and comes back for review after 90 days by default.
- **A finding is only marked fixed when the scanner that found it ran successfully**
  and no longer reports it.
- **A secret's value is never kept.** Gitleaks reports it, and Scentry uses it only to
  find the secret on its line. The finding keeps that line, cut to the part around the
  secret, with the value (and any other secret Gitleaks found that shows there)
  replaced by a note of its length and the kind of characters in it:
  `api_key = "[secret: 40 hex digits]"`, or *looks like a placeholder* for a value
  such as `${API_KEY}`. That's usually enough to tell a real key from a hash or an
  example. A line holding a secret that isn't there as written (Gitleaks decodes
  base64, say) isn't kept at all, only the note.

## How a repository is graded

Each **problem** costs points once (critical 25, high 10, medium 3, low 1), however
many places it is found in: thirteen unpinned actions are one thing to fix. Two
scanners' rules that flag exactly the same places count once, at the worse severity. An
open critical caps the grade at D, an open high at B, and an incomplete scan at B. A is
90+, B 80+, C 70+, D 60+. The target's page shows the arithmetic, and its JSON export
lists the problems. A rule's severity is the scanner's, unless you've
[set it for every repository](portal.md#findings-and-suppressing-them).

A finding its scanner rates **low confidence** (Semgrep, Bandit and zizmor rate theirs)
counts a step lower: a high one as a medium, for 3 points and no cap; a low one for
nothing. A problem counts as the worst of its findings graded so, so one place the
scanner is sure of counts in full. The target's page marks a problem counted lower.

A package OpenSSF lists as **malicious** (an advisory named `MAL-…`) is critical. Those
advisories carry no severity, but it's code written to harm whoever installs it. One that
was open as something milder is announced again when it turns out to be malicious.

A crate RustSec says is **unmaintained** is graded low. That's a notice, not a flaw:
it won't get fixes, but nothing in it is known to be wrong. osv-scanner reports these
as vulnerabilities, so when it finds a Rust advisory it is asked again for its JSON
report, which carries RustSec's mark. If that fails, they stay as reported, and the
scan's page says so.

A **requirements file without a lockfile** (`requirements.txt`, `requirements-dev.txt`,
`requirements_runtime_manifest.txt`...) lists what to install, often as ranges, not
what is installed. For the packages it doesn't name, osv-scanner works out the rest
itself, versions included, from deps.dev. Those versions needn't be what pip installs:
it gave one project `requests` 2.9.2, from 2016. So a vulnerability in a package the
file doesn't name counts a step lower, like a rule its scanner is unsure of, and the
AI's models are told the version is osv-scanner's guess. A lockfile, or a file made
by `pip freeze`, gives the real versions.

One vulnerability is one problem, whatever it is called. osv-scanner names it by its
CVE, Barkley (for a repository that holds an HA integration) by its GHSA, in one finding
per package; every alias either lists links the names. A finding that only repeats
vulnerabilities another finding reports is marked **same vulnerability** on the
target's page: it is counted, and announced, once. Suppressing a vulnerability under one
name covers its other names too.

A Home Assistant integration or card isn't graded A–F: it gets Barkley's
[Threat and Exposure](home-assistant.md#threat-and-exposure) readings.

## Security, bugs and code quality

Each finding is about one of three things, and only what's about security counts in full:

| About | Costs | Caps the grade | Announced |
|---|---|---|---|
| Security | All of its points | Yes, as above | Yes |
| A bug (wrong results, crashes, slowness) | A quarter of them: a high one 2.5 | No | If you ask for it |
| Code quality (style, old-version compatibility) | Nothing | No | If you ask for it |

The grade says how far to trust the code, so bugs pull it down without drowning that out:
it takes four high bugs to cost what one high security problem does. The points are added
up as they are, and the score is rounded to a whole number.

What isn't security is marked **bug** or **code quality** wherever it's listed. The
Findings tab can show one kind by itself, the lists of repositories count bugs apart, and
the exports and the AI models are told. A bug and a security problem on the same line are
two things to fix, and cost points each.

[Ruff](#ruff) finds only bugs. A few of Semgrep's rules aren't about security either, but
about correctness, performance or Python versions, as their names say
(`python.lang.compatibility...`). Linters call nearly everything an error, so what isn't
security is medium at most, unless Scentry rates a rule higher, or you do.

## When a repository is scanned

When it's added, on its interval (weekly by default, for new advisories and rules), when
you press **Scan now**, and on each new commit. Every `SCENTRY_COMMIT_POLL_MINUTES`
(15), when it has nothing queued, the runner asks the git host what the branch (or the
default branch) points at, with `git ls-remote` and the same token as a clone: one small
request, nothing downloaded. A commit that hasn't been scanned is queued. It polls
rather than waiting for webhooks, so the portal needn't be reachable from the internet.
Each target's page can switch this off; local paths aren't watched.

## Repositories too big to clone

A repository too big to clone whole is fetched as its latest commit only: one bigger
than 200 MB on GitHub (with its history, as GitHub's API gives it,
`SCENTRY_FULL_CLONE_MAX_MB`), or one whose full clone takes longer than five minutes or
doesn't fit in the runner's work space (`SCENTRY_WORK_SIZE`). Every scanner still reads
all of its files, but Gitleaks doesn't look for secrets in older commits; the scan's
page says so, and why. A repository whose latest commit alone takes longer, or doesn't
fit, fails with that reason.
