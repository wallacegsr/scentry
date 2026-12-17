# Notifications

Set `SCENTRY_NOTIFY_URLS` to one or more [Apprise](https://github.com/caronc/apprise/wiki)
URLs, separated by spaces or commas, and Scentry tells you when something is worth a
look: ntfy, Gotify, Discord, Slack, Telegram, Matrix, e-mail, Pushover and about a
hundred more. The System tab shows whether sending works, and has a **Send a test**
button.

## What gets a message

| When | Default |
|---|---|
| An installed integration or card shows a sign of a threat, or Exposure at `SCENTRY_NOTIFY_EXPOSURE` or above | high: Grrrrr, BORK and Needs a leash |
| An offered update does, or reads worse than the installed version: a threat, or a higher Exposure level (the message lists what it changes) | on |
| The daily re-check finds a new advisory: newly announced, readings worse, or a new high or critical vulnerability | on |
| Every offered update, including the fine ones | `SCENTRY_NOTIFY_CLEAN_UPDATES=true` |
| A repository (yours or not): new or reopened security findings at `SCENTRY_NOTIFY_MIN_SEVERITY` or worse | high |
| The same for [bugs and code quality](scanning.md#security-bugs-and-code-quality) | `SCENTRY_NOTIFY_BUGS=true` |
| A target's scans start failing; the Home Assistant sync fails for 30 minutes | on |

These are the defaults. A target's page has **Notifications**, where it can be muted or
given its own Exposure level, severity, bugs, offered-update and failure settings;
anything left blank follows the default.

`SCENTRY_NOTIFY_EXPOSURE` replaced `SCENTRY_NOTIFY_SCORE_BELOW`. A score left in it from
the old variable is read as a level, as a target's own threshold was: 90 or more is
medium, 40 or less none, anything between high. The notifier's log says so, until it's
set to high, medium or none.

## What's announced of a repository

Each finding that's new or back, worst first, up to a few lines. A scanner that looks at a
repository for the first time, after others have scanned it before, gets one line instead:
*first results from bandit: 7 (7 high)*, counting the ones at the severity you're told
about. Those findings aren't new in the code, only to
Scentry. The scanner's later findings are announced like any other's.

## When they're sent

A result is announced once: a weekly rescan with the same result stays quiet, unless
the readings get worse (a new advisory, say), or a repository's findings are new. An app
Barkley couldn't give readings for counts as a failing scan.

Messages are digests. The notifier waits for the scan queue to drain, for no longer than
15 minutes (`SCENTRY_NOTIFY_MAX_WAIT_MINUTES`), so the first sync of a Home Assistant
with thirty integrations sends one message, not thirty. Results more than a day old when
the notifier sees them are not announced, so turning it on doesn't replay history. Set
`SCENTRY_PUBLIC_URL` for links to each result.

## In Home Assistant

To get them in Home Assistant itself, make an automation with a webhook trigger and use
`json://host.docker.internal:8123/api/webhook/<its id>`. That needs no token: the
`title` and `message` arrive as `trigger.json.title` and `trigger.json.message`.

## Secrets and scanned text

The URLs carry secrets (bot tokens, webhook ids), so only the **notify** container is
given them. Errors shown on the portal are scrubbed of them. Text that comes from
scanned code (names, file paths, rule titles) is cut down to plain letters, digits and
punctuation before it goes into a message, so a repository can't put a mention, markup
or a link in your notifications.

A message still tells the service carrying it (Discord, Telegram, Pushover...) which
repositories you scan and what was found in them. `SCENTRY_NOTIFY_DETAIL=minimal`
leaves that out: each notice says only what kind it is (*New findings*, *Scan failed*)
and links to the portal (`SCENTRY_PUBLIC_URL`), where the rest is.
