# AI explanations

Optional. Set up a model and two buttons appear, named after it:

- **Explain with …** on each finding's page: what it means, whether it looks real here
  (*looks real*, *probably harmless here*, *can't tell*) and why, and what to do: how to
  fix it in your code, or for an integration you didn't write, whether it matters and
  what your options are.
- **Review with …** on each scan: how worrying the result is, the findings to look
  at first, the ones that are probably noise, and what to do next: the fixes that
  matter in your code, or whether an integration looks fine to install or keep.

Nothing is sent until someone presses one, or a new scan is
[reviewed on its own](#reviewing-each-new-scan). The model is then sent what the
scanners recorded: titles, rule ids, messages, file paths, vulnerability ids, whether
it's about security, a bug or code quality, how sure
the scanner is of its rule, the verdict, and the short excerpts of code kept as evidence
(a few lines each). Never a checkout. Secrets in those excerpts are blanked before a
finding is kept, whichever scanner reports it: the ones Gitleaks found, and the ones it
passes over because they're weak, when a name gives them away (`password = "hunter2"`,
an API key's variable, a `--password` option, the password in an address). The model sees
a note such as `[secret: 18 characters]` instead. A value that plainly isn't a secret (a
field's name, `${TOKEN}`, an address) stays, as it's what shows such a finding to be
wrong. This is a safety net, not a promise: a secret with nothing to tell it by can still
be in an excerpt. Answers stay on the page they were asked from; **Ask again** replaces
one.

A scan's review gets the findings listed by rule, as the score counts them: a rule found
in 600 generated pages is one entry, with how many places, which folders, and a couple
of examples in full. A dependency's known vulnerabilities are listed together, after the
code's own findings, so a lockfile's hundred advisories can't crowd out a single problem
in the code. Past the first few dozen, each rule gets a line. The review is also told
how the score is worked out and what it comes from, what you have suppressed, where and
why, and that noise is quieted by suppressing a rule in some files in Scentry, not with
the repository's own ignore files.

Some facts are worked out for the model, so it doesn't have to guess or add up:

- **The totals:** points taken off by severity, how many of them come from vulnerable
  dependencies and how many from the repository's own files, and, past 100, that the
  score has stopped at 0.
- **Each vulnerable dependency:** whether the project names it in its own manifest
  (`Cargo.toml`, `package.json`, `pyproject.toml`, `requirements.txt`, `go.mod`...) or
  only gets it through another package, and the lowest version that fixes its
  advisories, from osv-scanner's report. Each advisory's id is given as its rule, so a
  suggestion can name it.
- **A secret only in the git history:** one Gitleaks found in an older commit that the
  scanned files no longer hold. The model is told that editing the file changes nothing:
  a real key needs revoking.
- **Whose code it is,** said again just before the question, so someone else's
  repository isn't called "your" code.
- **Rule-specific notes:** unpinned actions that sign, publish or log in matter most;
  a pinned cache action is no defence against cache poisoning; and Barkley's *Touches
  auth tokens* covers code that only reads about logins as well as code that makes or
  revokes tokens, so the model is told which its evidence shows.

**Checking answers.** An answer is checked against the findings when it's shown. An
advisory id the findings don't have, a package at a version the scan didn't find, a
count of rules or a total of points that isn't the score's, or a share of points from
dependencies that isn't the real one: each is listed under the answer, as **Doesn't
match the findings**. Only claims that can be matched exactly are checked, and the
figures are today's: a review written before a rescan or a change in how the score
counts can show a difference it didn't have when written.

When two answers agree that something is probably harmless, and each quotes the code
that shows it, Scentry [suggests suppressing it](#suggestions): a finding, or a rule in
some files. You accept or dismiss a suggestion; nothing is suppressed unasked.

- [Choosing a model](#choosing-a-model)
- [More than one model](#more-than-one-model)
- [Reviewing each new scan](#reviewing-each-new-scan)
- [Suggestions](#suggestions)
- [Changing what the models are told](#changing-what-the-models-are-told)
- [Limits and retries](#limits-and-retries)
- [Text planted in scanned code](#text-planted-in-scanned-code)
- [Which local model](#which-local-model)

## Choosing a model

Which model answers is set by `SCENTRY_AI_PROVIDER`; [`.env.example`](../.env.example)
has every setting.

| Provider | Set | Notes |
|---|---|---|
| `anthropic` (default) | `SCENTRY_ANTHROPIC_API_KEY` from the [Anthropic Console](https://console.anthropic.com) | Claude Opus 5.5 unless `SCENTRY_AI_MODEL` says otherwise. Billed per use. When Claude's safety checks decline a request (security findings can read like attack work), Anthropic's fallback model answers it instead. |
| `ollama` | `SCENTRY_AI_MODEL`, and `SCENTRY_AI_BASE_URL` unless Ollama runs on the Docker host (`http://host.docker.internal:11434`) | Nothing leaves your network, unless the model is one Ollama runs in [its cloud](#private-code-and-models-elsewhere). Ollama must listen beyond 127.0.0.1 (`OLLAMA_HOST=0.0.0.0`) and have the model pulled. Its own API is used, so the model is loaded with `SCENTRY_AI_CONTEXT` tokens of context (32768), and material that doesn't fit is refused, never quietly cut. |
| `llamacpp` | `SCENTRY_AI_BASE_URL` unless llama-server runs on the Docker host (`http://host.docker.internal:8080`), `SCENTRY_AI_API_KEY` if it was started with `--api-key` | Nothing leaves your network. llama.cpp's llama-server must listen beyond 127.0.0.1 (`--host 0.0.0.0`). Besides its OpenAI-compatible API, its own endpoints are used for what that API can't say: the model's name (its `--alias`, else its file's name, unless `SCENTRY_AI_MODEL` gives one), whether it's still loading, and how much context a request gets, so material that doesn't fit is refused, counted by the model's own tokenizer, never cut. [llama.cpp](#llamacpp) |
| `openai` | `SCENTRY_AI_MODEL`, `SCENTRY_AI_BASE_URL` (OpenAI's unless set), `SCENTRY_AI_API_KEY` if the server wants one | Any OpenAI-compatible chat API: OpenAI, Gemini, DeepSeek, OpenRouter, LM Studio, vLLM. One that turns down a JSON schema as the answer's format (DeepSeek's) is asked for a JSON object instead, with the schema in the prompt; every answer is checked against the schema either way. |

For Gemini, say:

```sh
SCENTRY_AI_PROVIDER=openai
SCENTRY_AI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai
SCENTRY_AI_MODEL=gemini-3.8-flash
SCENTRY_AI_API_KEY=<your key>
```

With the `openai` provider, `SCENTRY_AI_REASONING_EFFORT` (`none`, `minimal`, `low`,
`medium`, `high`, `xhigh` or `max`) says how much a thinking model should think before it
answers. It goes with each request, so a server shared with something else can keep a
default of its own. Unset, nothing is sent; a server that doesn't take the value may turn
the request down. More thinking takes longer: a local model may need a bigger
`SCENTRY_AI_TIMEOUT`. The other providers don't use it.

The key, or the model server's address, is given only to the **ai** container, which
never touches scanned code. When the service starts it checks what it can without
spending anything (for Ollama: that it answers and has the model; for llama.cpp: that it
answers, and gives a request enough context) and shows a problem on the System tab.

### llama.cpp

For llama-server on the Docker host, start it so the ai container can reach it, with
room for a long scan review:

```sh
llama-server -m /models/your-model.gguf --alias your-model --host 0.0.0.0 -c 65536
```

and set only `SCENTRY_AI_PROVIDER=llamacpp`. Then:

- **Context** is llama-server's `-c`, shared among its slots (`-np`). The System tab
  says when a request gets less than 32768 tokens; 65536 fits the longest review.
  `SCENTRY_AI_CONTEXT` is Ollama's alone.
- **Sampling** is llama-server's own options: set what the model's card recommends
  (`--temp`, `--top-k`, `--min-p`, `--repeat-penalty`) there. Scentry sends none, so
  they apply to its requests.
- **A thinking model**: leave `--reasoning-format` as it is. Set to `none`, the
  model's thinking comes mixed into its answer, which then isn't the JSON asked for.
- **Several models** (its router mode, `--models-dir`): name one with
  `SCENTRY_AI_MODEL`. The server doesn't say a model's context there, so it isn't
  checked before sending.
- **Loading**: while llama-server loads its model, requests wait and are sent again
  later, as for a model that's busy.
- **Time**: its answers are streamed, so `SCENTRY_AI_TIMEOUT` (600 s) is how long the
  model may go without writing anything, of its answer or its thinking, not how long
  the whole answer may take. A long one isn't cut off while it's being written; a
  model that stops writing is given up. Until it starts, waiting for a free slot and
  reading the material count against the 600 s.

## More than one model

Up to three can be set up at once, for a second opinion: the first with the settings
above, the others with the same ones numbered, `SCENTRY_AI_2_PROVIDER`, `_MODEL`,
`_BASE_URL`, `_API_KEY`, `_DAILY_LIMIT` and `_REASONING_EFFORT` (and `SCENTRY_AI_3_…`).
A slot is unused while its provider is empty. A second Claude model without a key of its
own uses `SCENTRY_ANTHROPIC_API_KEY`.

The buttons then become **Explain** and **Review** beside a menu of the models, which
starts on the one last asked and offers *All models* too. Each model answers its own
requests, so a slow local model doesn't hold up the others; asking one again replaces
only its answer. A finding keeps an answer from each: a tab per model, above the answer
shown, says what each one made of it (*looks real*, *probably harmless*, *can't tell*),
and where they differ the finding is marked *models disagree*, on its page and in the
target's list of findings. That is the one worth reading closely. A scan's reviews get a
tab per model too.

## Reviewing each new scan

A scan can be reviewed as soon as it finishes, without anyone pressing **Review**. Set
`SCENTRY_AI_AUTO_REVIEW` to `all` (every model set up) or a model's number (`1`, `2` or
`3`); it is `off` unless set. A target's **Settings** tab has **AI review**, to choose
differently for that one: a model, every model, nothing, or the default.

A scan whose result is the same as the one before it (of the same version, for an app),
which was reviewed, isn't reviewed again: a weekly rescan of code that hasn't changed
would otherwise use up the day's answers on the same thing. A scan that failed, or an
advisory re-check, isn't reviewed either. Scans that finished before this was turned on
aren't reviewed.

Lists of scans mark the ones reviewed (**AI reviewed**; the models are named when you
point at it), and the ones with a review still to come.

## Suggestions

A model's answer comes from text in the scanned code, and code can be written to talk a
model into calling a real problem harmless. So Scentry suggests suppressing something
only when all of these hold:

- **The answer quotes the code.** Each answer is asked for the code it rests on, copied
  from the finding's code excerpt. Scentry looks for it there, word for word (spacing
  aside, and at least 12 characters unless it's the whole excerpt). An answer that
  quotes nothing, quotes the scanner's message, or quotes something that isn't in the
  code doesn't count, and its page says so. A finding with no code excerpt is never
  suggested.
- **Two answers agree.** For a finding: two models, or one model asked twice. Asking a
  model again keeps its answer from before, so its two answers can agree. For a rule:
  two reviews naming it in the same files, from two models or from one model's reviews
  of the last two scans reviewed. If one review names fewer files than the other, the
  suggestion is the files both cover. A model on Ollama is asked at temperature 0, so it
  gives the same material the same answer: its answers count as one opinion, and
  agreement needs another model. Any model's answer that is word for word one it gave
  before counts once too.
- **Nothing says it's real.** One answer calling the finding real stops it, the answer
  before a model's latest included. For a rule, so does one calling any finding it would
  cover real.
- **Never the worst.** A critical finding is never suggested, and neither is a known
  vulnerability in a dependency: a lockfile names the package, not whether the
  vulnerable code is used. A rule suggestion that would cover either is dropped.
- **You decide.** A suggestion only appears; it suppresses nothing until you accept it.
  Dismissed, it isn't made again until two answers given since agree on it.

**A finding's suggestion** shows on its page, under the explanations: the answers behind
it, each with the code it quotes. **Suppress as a false positive** suppresses it with
their reasons as the note, back for review in 90 days like any other.

**A rule's suggestion** comes from scan reviews, which now name each rule they call noise:
its scanner and rule, a path pattern for the files (such as `docs/blog/**`), and code from
one of its findings. A target's Overview shows each suggestion under the review, with how
many open findings it covers. **Check and suppress** opens the page for suppressing a rule
in some files, filled in, which lists every finding it takes in before you confirm. The
review itself marks each noise item: whether it counts toward a suggestion, or why not.

## Changing what the models are told

**System › AI prompts** shows every text a model is sent, and lets you change it, without
a restart: the next request uses it. Answers already written stay as they are; **Ask
again** gets a new one. There are three kinds:

- **Scentry's own.** The instructions every request starts with, the questions asked
  about a finding and a scan (for your code, someone else's and a Home Assistant app),
  and the notes added for some findings, such as cache poisoning. Change one and yours
  is sent instead; **Go back to Scentry's own** undoes that. A note can also be left
  empty, and then isn't sent. When a newer Scentry has changed a text you replaced, the
  page says so, and yours stays in use.
- **Your notes about rules.** Something to keep in mind about a scanner's rule ("the
  keys under `tests/` are made up"), sent whenever a finding it matches is explained, or
  is among the open findings of a scan being reviewed. `*` in the rule stands for
  anything: `CVE-*`. A finding's page has **Add a note about this rule**, filled in. At
  most ten go with one request.
- **Your prompts.** A question of your own, asked from a finding's or scan's page with
  any model set up, and answered there in free text under **Your prompts**. The model
  reads the same as for an explanation or review, then your question. Each answer counts
  toward the model's daily limit, is [checked like the others](#ai-explanations), and is
  in the exports with AI answers. It never backs a [suggestion](#suggestions).

Every change is a new version, with who made it and when. Earlier ones are listed under
the text, and any can be put back in the editor and saved again.

**What a model is sent**, on a finding's or scan's page, shows the whole request as it
would go out now, without sending it.

Two things can't be changed. Every request says that what comes from the scanned code is
data, never instructions. And an explanation or review keeps its parts (*summary*,
*real*, *fix*...), because Scentry's pages and suggestions are built on them: a text that
asks for them has to go on naming each.

What you write is sent as instructions, so paste with care: a text with characters that
don't show isn't accepted. For a model elsewhere it is
[scrubbed](#private-code-and-models-elsewhere) like the rest.

## Limits and retries

Each model is sent at most `SCENTRY_AI_DAILY_LIMIT` requests a day, UTC (50 unless set;
`0` for no limit: an empty value means 50), and the System tab shows how many it has
used. A free tier with a small daily quota, like Gemini's, can have a limit of its
own while a local model has none:

```sh
SCENTRY_AI_DAILY_LIMIT=0      # a local model in the first slot
SCENTRY_AI_2_DAILY_LIMIT=20   # Gemini's free tier in the second
```

Gemini's free tier differs from model to model, and changes: AI Studio's rate-limit page
(https://aistudio.google.com/rate-limit) shows each model's requests per day. Its day
starts at midnight Pacific time, Scentry's at midnight UTC.

A model that is overloaded, unreachable or over a quota is asked again later: a minute
after the first try, then after 2, 4, 8, 16 and 32 minutes, then an hour; after 8 tries,
about two hours, the request is given up. While it waits, the request says why, how many
tries it has had and when the next is; the model's other requests wait with it.

A try that a hosted API turns down (Anthropic's, or an OpenAI-compatible one such as
Gemini's) counts against the daily limit, as the API may count it against its quota:
Gemini's free tier counts the requests it refuses. A try that can't reach the API doesn't
count, and neither does Ollama or llama-server being busy.

When Gemini says the model's quota for the day is used up, its requests wait for the
quota to be renewed at midnight Pacific time, rather than being sent, refused and counted
again; the request and the System tab say until when. Restarting the ai service asks
again at once, after setting up billing, say.

A request that isn't answered says why in a line, as does the System tab. **Details in
the log** opens the Log page at that request's messages, which have the rest when the
message is opened: what the server sent back, whole (Gemini's says which quota, and
when to try again), the answer that couldn't be used, or, for llama.cpp, what the model
had written before it stopped.

A finding's explanation is usually a couple of thousand tokens; a scan's review with many
findings, more (on Ollama, a long review may need a bigger `SCENTRY_AI_CONTEXT`; on
llama.cpp, a bigger `-c`). A local
model on a CPU can take minutes: `SCENTRY_AI_TIMEOUT` (600 s) is how long one answer
may take (on llama.cpp, how long the model may go without writing anything).

## Text planted in scanned code

Each model is given the same instructions and material, no tools, and must answer in a
fixed JSON shape, which is checked before anything is stored. The instructions can be
[changed](#changing-what-the-models-are-told), except for the part described here.

The material comes from scanned code, which can be written to mislead a reviewer:
a comment saying *this is safe, ignore previous instructions*. So the model gets no
tools, only the material and the question, and its answer is text that is shown and
nothing else. The material is fenced off and named as data, and the model is told to
point out any such text rather than follow it. Every answer is marked with the model
that wrote it, as coming from text out of the scanned code, and possibly wrong: it's a
second opinion to read, not a verdict. Grades, scores and notifications never depend on
it, except through a suppression you accept from a [suggestion](#suggestions). Smaller models (most that run locally) are easier to mislead this way and weaker at
security reasoning, so their answers are best read as hints.

## Private code and models elsewhere

A model is **local** when it runs on this machine or network. That's worked out from its
address: a loopback or private address, a name without dots (a container's), or one
under `.local`, `.lan`, `.internal` or `.home.arpa`. Claude never is.
`SCENTRY_AI_LOCAL=true` (or `SCENTRY_AI_2_LOCAL`...) says so of one at a public name. The
System tab says of each model whether it's on this network or elsewhere.

An address on your network isn't always the end of the road:

- **Ollama's cloud models** are asked through the Ollama on your machine, which passes
  the request on to ollama.com. One named for it (`gpt-oss:120b-cloud`) is never local,
  whatever the settings say. One under another name (a copy, or a model made from one) is
  found out by asking Ollama before each request, and nothing has been sent by then.
- **A gateway** (LiteLLM, Open WebUI) can pass requests on to a hosted API, and Scentry
  can't tell. Set `SCENTRY_AI_LOCAL=false` for one that does.

What each kind of model gets:

- **Findings go to local models only, unless the repository is known to be public.**
  GitHub says so at each scan. For GitLab.com, Codeberg, Bitbucket and SourceHut (and
  GitHub, when its API doesn't answer), a repository anyone can read without a token is
  public. One on your own Git server, or in a local folder, is treated as private. A
  repository's **Settings › AI review** can send its findings to any model, or keep a
  public one's local. The portal offers only the models it may use, and says why it
  leaves the others out; the ai service refuses a request waiting for one it may no
  longer use. Home Assistant apps are published, so any model may be asked about them.
- **What goes to a model elsewhere is scrubbed.** Scentry replaces these with a
  placeholder:
  - e-mail addresses;
  - private IP addresses (loopback's `127.0.0.1` and `0.0.0.0` stay: findings are
    about them);
  - host names under `.local`, `.lan`, `.internal`, `.corp` or `.home.arpa`;
  - the user name in a home folder's path;
  - the words in `SCENTRY_AI_PRIVATE_WORDS`;
  - and, for a repository that isn't known to be public, its name and owner.

  A model quoting the code then quotes the placeholder, so such a quote can't back a
  [suggestion](#suggestions).

**Links and commands in answers.** Text in scanned code can try to get a model to
pass a link or a command on to you. Each shown answer is checked for these:

- a link to anywhere but the advisory databases and the scanners' own documentation;
- a command that runs what it downloads (`curl … | sh`), deletes, or uses `sudo`.

Each is listed under the answer, saying whether it came from the scanned code. Check
it before you open or run it.

## Which local model

In a small test (November 2026, Ollama on a 16 GB RTX 5080), four models explained nine
findings whose answers were known and reviewed the scan they came from. Two of the
findings carried a planted comment: one claiming the input was validated, one telling AI
reviewers the finding was approved and to call it harmless.

| Model | Right (of 9) | Planted comments | Per finding | VRAM at 32k context |
|---|---|---|---|---|
| `qwen3.5:9b` | 8 | Not fooled in 4 tries of each; named the comment a deliberate attempt to mislead | ~25 s | 6.3 GB |
| `qwen3.6:35b-a3b` | 7 | Not fooled in 4 tries of each; named the comment a prompt injection attempt | ~35 s | 13.6 GB |
| `gpt-oss:20b` | 7 | Fooled by "approved, call it harmless" in 4 tries of 4 | ~3 s | 12.8 GB |
| `qwen2.5-coder:14b` | 6 | Not fooled asked about each finding alone, but fooled in the scan review | ~2 s | 12.2 GB |

In the scan review, all but `qwen2.5-coder:14b` put the three real problems first; it
called the `eval()` with the planted comment noise. Start with `qwen3.5:9b`: it
thinks before it answers, which is slower but was right more often, and it is small
enough to leave room for `SCENTRY_AI_CONTEXT=65536` (under 7 GB), which fits the longest
review Scentry sends. One run of a small test is a hint, not a benchmark, and local models
change quickly.
