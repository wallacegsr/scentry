# The portal

- [Finding your way around](#finding-your-way-around)
- [Lists, sorting and export](#lists-sorting-and-export)
- [Findings and suppressing them](#findings-and-suppressing-them)
- [A finding's page](#a-findings-page)
- [Sharing a finding](#sharing-a-finding)
- [The log](#the-log)

![The overview](images/overview.png)

## Finding your way around

Tabs across the top: **Overview**, **Home Assistant**, **Repositories** and **System**
(Home Assistant, notifications, AI explanations and
[what the models are told](ai.md#changing-what-the-models-are-told), the
[scanners](scanning.md#turning-a-scanner-off), rules, the log and the exports). Home
Assistant has three lists under it: **Installed** (what the Marketplace has installed),
**Not installed** (checked before installing, or since removed) and **Marketplace**.
Repositories has two: **Mine**, your own code, and **Others**, repositories you use,
run or are deciding about. They are scanned the same way; an AI explanation of a
finding in someone else's code is written for a person who can't change it. Each
repository's page moves it between the two.

The overview shows each list's results at a glance, what needs a look (failed scans, an
app with a sign of a threat or high Exposure, an update that reads worse, low scores,
critical or high findings) and the latest scans. A row leads to its page: a target, then
each finding on a page of its own.

![The Home Assistant list](images/home-assistant.png)

## Lists, sorting and export

Every table sorts by clicking a column heading and has a search box. Both are done by
the server, as part of the address, so a sorted or filtered table can be bookmarked.
**Add a target** is a button on the Mine, Others and Not installed lists; it, and the
other forms (notifications, suppressing, removing), open in a pop-up. **Export**, in
the header of the overview, each tab and each target, downloads what that page covers:
JSON, findings as CSV (open, or all), and for a target SARIF too. A target's export can
also be JSON with AI explanations: every model's explanation of each finding (`ai`) and
review of each scan (`ai_reviews`), each with the model that wrote it. Light and dark
follow the system.

The lists of targets, and a target's findings, can be **Cards** or a **Table** (the
switch above the list), sorted and searched the same way; the choice is kept in a cookie,
for each kind of list. An app's card says in a sentence or two what matters most about
it, with a few chips: the worst kinds of finding, then its privacy notes.

![A repository's page, with its grade worked out](images/repository.png)

## Findings and suppressing them

A target's findings show when each was first seen and when a scan last reported it. To
suppress several at once, tick them on the Open tab (or search, for a rule's name, say,
and **tick all shown**), then **Suppress ticked…**: one reason and review date for all
of them, and one note for all, or a note of its own for any of them. A finding's own
**Suppress** can also take the target's other open findings from the same rule with it.

Semgrep, Bandit and zizmor also rate how sure they are that a rule finds a real problem,
and a finding keeps the rating. One rated low is marked **low confidence** in the list,
as what it flags is often fine (search for *low confidence* to see them together); the
finding's page gives any rating. It is in the exports, and the AI models are told it.
In the grade, a finding rated low counts a step lower:
[How a repository is graded](scanning.md#how-a-repository-is-graded).

A finding that isn't about security is marked **bug** or **code quality**, and counts for
less: [Security, bugs and code quality](scanning.md#security-bugs-and-code-quality). Where
a target has more than one kind, the Findings tab offers each by itself.

Those are suppressed one by one: a new test or form, or an edit to the lines a finding
quotes, brings the same false positive back as a new finding. For that, a finding's
**Suppress** also offers **suppress this rule in a folder**: one rule, in the files that
match a pattern (`tests/`, or `src/**/*.html`), never in every file. The page shows the
open findings the pattern takes in before anything is suppressed; after that, each
finding of that rule a scan opens in those files is suppressed as it's found, new code
included, until the review date. The target's page lists these, with how many findings
each covers, and **Remove** opens them again. A finding reopened by hand stays open.

Someone else's code kept in a repository (folders such as `node_modules/`, `vendor/`,
`third_party/`, `wwwroot/lib/` and `site-packages/`, and minified `.min.js` and `.min.css`
files) is rarely yours to fix. A repository's **Settings** tab has **Skip vendored
code**: its findings there, of any rule, are suppressed as *third party code*, now and
as scans find them, and the Findings tab says how many. They're still scanned for, and
listed under Suppressed; turning it off opens them again. A known vulnerability isn't
skipped: a vulnerable package kept in the repository ships with it. As with any
suppression, the grade follows at the next scan.

A rule that's noise in every repository can be dealt with once, under **System ›
Rules**: every rule found in a repository (the scanners' own, and known
vulnerabilities apart), how many findings it has open and in how many repositories.
A rule's page says what it looks for and where it's found, and sets it for every
repository: **turned off**, which suppresses its findings as *rule turned off*, now and
as scans find them, or a **severity** of your choosing, for the grade and
notifications. Either needs a note saying why, shown on each finding it changes; a
finding's page links to its rule's. Putting a rule back as the scanner has it opens
what it suppressed (unless something else holds it: a rule suppressed in those files,
or vendored code a repository skips) and restores the scanner's severity. A Home
Assistant app's findings aren't changed: Barkley's readings grade those.

## A finding's page

![A finding in plain words](images/finding.png)

A finding's page puts it in plain words first. For a Home Assistant finding they're
Barkley's: what it means and whether to worry. For a vulnerable package: whether a
release fixes it, how far behind the newest release it is (and whether that one is years
old), whether the app asks for it itself or it comes in through another library, each
advisory linked to its record on OSV, and what you can do about it, which for someone
else's app is to ask its developer. For your own code, it's the rule's longer
description and documentation page, when the scanner gives them. The scanner's own
message and code excerpt follow. With [AI explanations](ai.md) set up, a model's
explanation can be asked for here too; when two answers agree it's harmless, each quoting
its code, it is [suggested for suppressing](ai.md#suggestions). Below it, your own
[prompts](ai.md#changing-what-the-models-are-told) can be asked about the finding.

## Sharing a finding

**Share**, on a finding's page, writes it up as Markdown for a GitHub issue, a security
advisory or a message: what was found, by which scanner and rule, a link to the line at
the commit that was scanned, the code excerpt, and, if you choose, one model's AI
explanation or every model's, each marked as a model's. Copy it from the page or download it as a `.md` file. When the code
is on GitHub, **New issue** opens that repository's new-issue page with it filled in, for
you to check and submit; Scentry sends nothing. For an integration or card, which is
someone else's code, the page points to the repository's security page first: something
exploitable is best reported privately. Text from the scanned code (and the model's)
comes out as plain text: it can't add links or formatting, or @mention anyone. A secret
scanner's excerpt is left out, and so is the AI's advice about installing an add-on.

## The log

**Log**, from the System tab, is what every service did and what went wrong, in one
place and newest first: a scanner that didn't finish, a scan that failed, a notification
that wasn't delivered, a lost connection to Home Assistant, a model that couldn't be
reached. Whatever someone changes or asks for in the portal is there too, with who did it:
a finding suppressed and why, a repository removed, a scan or an AI answer asked for, a
wrong password. Search it, show one service, or only warnings and errors; a scan it mentions is
a link. It holds Scentry's own messages and other software's warnings and errors, not
each page view; secrets a service holds (tokens, passwords, notification URLs) are
blanked before a message is kept. A service can add only its own lines, and can't change
or remove any; the portal clears out old ones. It's kept `SCENTRY_LOG_DAYS` days (14). Each
container's output (`docker compose logs`) still has every line.
