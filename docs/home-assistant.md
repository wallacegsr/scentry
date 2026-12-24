# Home Assistant

Scentry judges a Home Assistant integration or card with
[Barkley](https://github.com/ha-barkley/ha-barkley). Connected to your Home
Assistant, it follows what the Marketplace (HACS) installs and offers.

- [Connecting Home Assistant](#connecting-home-assistant)
- [Searching the Marketplace](#searching-the-marketplace)
- [Threat and Exposure](#threat-and-exposure)
- [What an app does with your data](#what-an-app-does-with-your-data)
- [What an update changes, and new advisories](#what-an-update-changes-and-new-advisories)

![An integration's page: where its data can go](images/app-data.png)

## Connecting Home Assistant

With this set up, Scentry follows what the Marketplace has installed:

- every installed integration and card becomes a target, scanned **at the version
  installed**, and rescanned weekly;
- an **update the Marketplace offers is scanned before you install it**, and shown
  next to the installed version's result;
- after an update, the new version is scanned (usually it already was, as an offer);
- an uninstalled one stops being rescanned and keeps its history.

The list is read at start, right after any install or uninstall (HA 2026.11 and
later report these), every 10 minutes as a fallback, and when you press **Sync now**.
Themes and other kinds the scanner doesn't cover are counted but not scanned.

1. In Home Assistant, create a user for Scentry and make it an **administrator**:
   HA only lists the Marketplace for admins. Sign in as it, then Profile → Security →
   Long-lived access tokens → Create token.
2. Set `SCENTRY_HASS_URL` and `SCENTRY_HASS_TOKEN`. For HA Container on the same Docker
   host (`network_mode: host`), the URL is `http://host.docker.internal:8123`;
   otherwise use HA's address on your network.
3. Set `SCENTRY_PUBLIC_GITHUB_TOKEN`: a GitHub fine-grained token for "Public
   repositories" with no permissions added. Scans fetch through GitHub's API, which
   allows 60 requests an hour without a token, enough for only a few integrations;
   a token raises that to 5,000 and can't read or change anything. When the limit runs
   out anyway, scans wait for it to reset and then carry on.
4. Restart the stack. The Home Assistant and System tabs show the connection, and its
   error if any.

An admin token can do almost anything in Home Assistant, so it is kept to one place:
the **hass-sync** container, which reads the Marketplace's list only (names, versions,
descriptions). The commands it can send are fixed in its code
([`src/scentry/hass.py`](../src/scentry/hass.py)): the Marketplace list, the
subscription to install events, and nothing else. It never touches scanned code, and
the runner, which does, still can't reach your network. Over plain `http://` the token
crosses your LAN unencrypted; use `https://` if HA has a certificate.

Works with HA 2026.11+ (the Marketplace in Core) and with older HA running the HACS
integration, which can't report installs, so changes there are picked up by the
10-minute check. On HA OS or Supervised, Barkley does this as an add-on.

## Searching the Marketplace

The list the sync reads holds the whole catalog, not only what is installed, so the
portal keeps a copy: the **Marketplace** tab finds any integration or card by name,
owner/repo or a word from its description, and **Scan** checks the version the
Marketplace would install, before you install it. (Without a version from HA, Barkley
picks it the way the Marketplace would.) Such a scan isn't repeated unless you ask;
once you install the item, the sync takes the target over. Only an entry that is in the
catalog can be scanned from there. Names and descriptions are the publishers' own text,
shown as plain text.

## Threat and Exposure

An integration or card is judged by Barkley's two readings, not by one score:

- **Threat** counts only signs of malicious behavior: none, possible or found (sending
  your data out of your home, a package known to be malware, hidden code that runs).
- **Exposure**, 0 to 10, counts what lets someone who isn't an administrator in: pages
  that skip Home Assistant's login, login tokens the app may hand out, known
  vulnerabilities in its libraries, code it loads from another site while it runs. Low
  is under 2, medium under 5, high from 5.

The words follow both: **BORK BORK BORK** (a threat found) and **Grrrrr** (a possible
one) whatever the Exposure; with none, **Good Boy** (low Exposure), **Needs training**
(medium) or **Needs a leash** (high). The page says why, in Barkley's words. Scans made
with a Barkley before 0.15.1 also have its 0–100 capability score: what the code openly
uses (the network, files, other integrations' data), which judges nothing. Barkley has
dropped it since.

`SCENTRY_HA_NETWORK` says where Home Assistant runs: `home` (the default), `shared` (a
shared or work network, Exposure counts 1.25 times) or `internet` (reachable from
outside through a port forward or a tunnel: 1.5 times, and a library vulnerability keeps
its own severity, critical when CISA lists it as exploited, instead of medium at most).
Findings in files that never run in Home Assistant (test scripts it never loads,
JavaScript a browser can't run) are left out, as Barkley leaves them out of both readings.

Barkley's checks have a key that changes when a newer Barkley would find something else.
Two reports made with different checks (or another `SCENTRY_HA_NETWORK` exposure) are
never compared: the update would seem to change what Barkley changed. When the runner
starts with new checks, it scans each installed and offered version again, and works out
the readings of stored scans from their reports, without fetching anything.

## What an app does with your data

An integration's or card's page, and each of its scans, shows what Barkley's report says
beyond the findings (so does a repository of yours that holds an integration):

- **Where your data can go**: a diagram of the private data it reads (logins,
  `secrets.yaml`, other integrations' credentials…) and the places its code can connect
  to (sites, your own network, a server the developer runs, a port on a device). A red
  line marks a path Barkley found from your data to a place: solid when traced in the
  code, dashed when only possible. Below it are the privacy notes (telemetry,
  unencrypted connections…), which are never scored, and every address and port in the
  code.
- **What it can do inside Home Assistant**, in plain words.
- **The developer's security habits**: what the app's repository shows about keeping it
  safe: security scans in its workflows, Dependabot or Renovate, a security policy,
  update pull requests left waiting, open issues that look security-related. Every check
  green is **A+ security habits**. Context only: never part of the score.

The plain words are Barkley's own explanations, asked of Barkley on the runner when a
version is scanned. Scans from before this get them while the runner is idle, a few
seconds each, from the stored report and without fetching anything. The diagram and the
habits are drawn from the stored report, so older scans show them straight away.

## What an update changes, and new advisories

When an update is offered, its scan page shows **What changed since** the installed
version, and how its result moved: Barkley's comparison of the two reports (`sniff-test
diff`), the changes that matter first (a new finding, a new host the code talks to, a
package added, a new publisher), then a count of the rest. Every other Home Assistant
scan is compared with the last scan of the version before it. Comparing reads two
reports and fetches nothing.

A vulnerability published after a version was scanned would otherwise wait for next
week's rescan. Once a day (`SCENTRY_RECHECK_HOURS`, 24) the runner, when it has nothing
queued, asks OSV again about the packages each installed and offered version resolved,
which Barkley keeps in its store on the runner's `/cache` volume. That fetches no code
and asks GitHub nothing; it takes seconds. When the advisories changed, the result is a
new scan tagged **advisories re-checked**, compared with the scan it re-checked. A scan
page has **Check advisories again** to do it on the runner's next idle moment. An app
Barkley kept no package list for (it has no packages, or too long a list) has nothing to
ask about: its scan page says so, and it waits for its rescan. So do scans that aren't in
Barkley's store, such as those made before this existed.
