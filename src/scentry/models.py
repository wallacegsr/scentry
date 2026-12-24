"""Database model: targets, the scans run on them, and the findings that persist across scans."""

from __future__ import annotations

import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    ColumnElement,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    and_,
    false,
    or_,
    true,
)
from sqlalchemy.ext.hybrid import hybrid_property
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

PROFILES = ("owned", "ha")
SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
KINDS = ("security", "bug", "quality")  # what a finding is about (Finding.kind)


def utcnow() -> datetime.datetime:
    """Naive UTC, so values compare the same on SQLite and Postgres."""
    return datetime.datetime.now(datetime.UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Target(Base):
    """Something to scan.

    profile "owned": `source` is a clone URL (or a local path); findings are triaged.
    profile "ha": `source` is owner/repo of a Home Assistant integration or card; each
    scan is a verdict on the version the Marketplace (HACS) would install.
    """

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    profile: Mapped[str] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(500))
    ref: Mapped[str | None] = mapped_column(String(200), default=None)
    interval_hours: Mapped[int] = mapped_column(default=168)  # 0 = manual scans only
    enabled: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)

    # "manual": added in the portal. "hacs": found installed in Home Assistant by the
    # hass-sync service, which keeps the fields below current.
    origin: Mapped[str] = mapped_column(String(20), default="manual")
    hacs_kind: Mapped[str | None] = mapped_column(String(20), default=None)  # integration|card
    installed_version: Mapped[str | None] = mapped_column(String(100), default=None)
    available_version: Mapped[str | None] = mapped_column(String(100), default=None)
    hacs_seen_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    hacs_removed_at: Mapped[datetime.datetime | None] = mapped_column(default=None)

    # Notifications about this target. Muted: none at all. The rest override the
    # notifier's SCENTRY_NOTIFY_* defaults; None = use the default.
    notify_muted: Mapped[bool] = mapped_column(default=False, server_default=false())
    # ha: announce Exposure from this level (medium, high), or "none": only threats.
    notify_exposure: Mapped[str | None] = mapped_column(String(10), default=None)
    notify_min_severity: Mapped[str | None] = mapped_column(String(10), default=None)  # owned
    notify_bugs: Mapped[bool | None] = mapped_column(default=None)  # owned: bugs too
    notify_clean_updates: Mapped[bool | None] = mapped_column(default=None)  # ha, installed
    notify_failures: Mapped[bool | None] = mapped_column(default=None)

    # A repository (profile "owned", scanned by every general scanner): the user's own
    # code (Repositories › Mine), or someone else's (› Others) that they use, run or are
    # deciding about. Says nothing about a Home Assistant target.
    mine: Mapped[bool] = mapped_column(default=True, server_default=true())

    # A repository: scan each new commit on the branch (ref, or the default branch). The
    # runner asks the git host for the branch's head now and then (commits.py).
    watch_commits: Mapped[bool] = mapped_column(default=True, server_default=true())
    head_sha: Mapped[str | None] = mapped_column(String(64), default=None)  # last seen
    head_checked_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    head_error: Mapped[str | None] = mapped_column(Text, default=None)

    # Which models review each new scan of it, unasked: "off", "all", or a model's slot
    # ("1", "2", "3"). None: SCENTRY_AI_AUTO_REVIEW, as the ai service says (AiState 1).
    ai_review: Mapped[str | None] = mapped_column(String(10), default=None)
    # Which models its findings may be sent to: "any", or "local" (a model on this network
    # only: AiState.local). None: "any" for a Home Assistant app and for a repository known
    # to be public, else "local" (ai.sends_to). Kept by the ai service too, not only the
    # portal.
    ai_models: Mapped[str | None] = mapped_column(String(10), default=None)
    # Whether a repository is private, as the site it's on last said (acquire.Fetched).
    # None: not known.
    private: Mapped[bool | None] = mapped_column(default=None)

    # A repository: its findings in someone else's code kept in it (node_modules/, vendor/,
    # minified files: findings.vendored) are suppressed as third party code, by the
    # setting, until it's turned off. A known vulnerability never is.
    skip_vendored: Mapped[bool] = mapped_column(default=False, server_default=false())

    @property
    def update_offered(self) -> bool:
        return bool(
            self.installed_version
            and self.available_version
            and self.available_version != self.installed_version
        )

    scans: Mapped[list[Scan]] = relationship(
        back_populates="target", cascade="all, delete-orphan", order_by="Scan.id.desc()"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="target", cascade="all, delete-orphan"
    )
    ai_notes: Mapped[list[AiNote]] = relationship(cascade="all, delete-orphan")
    ai_dismissals: Mapped[list[AiDismissal]] = relationship(cascade="all, delete-orphan")
    rule_suppressions: Mapped[list[RuleSuppression]] = relationship(
        cascade="all, delete-orphan", order_by="RuleSuppression.id"
    )


class Scan(Base):
    """One scan of a target. What Barkley wrote about it (report, plain, diff: up to a
    megabyte each) is read from the database when it's asked for, not with every scan a
    list shows: a query that needs it for many scans says so (undefer)."""

    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    ref: Mapped[str | None] = mapped_column(String(200), default=None)
    commit_sha: Mapped[str | None] = mapped_column(String(64), default=None)
    # Profile "owned": why only the latest commit was fetched (a repository too big to
    # clone whole), so secrets in older commits weren't looked for. None: all of it.
    shallow: Mapped[str | None] = mapped_column(String(300), default=None)
    queued_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    # A queued scan isn't started before this: set while GitHub's API limit is used up.
    not_before: Mapped[datetime.datetime | None] = mapped_column(default=None)
    # False when a scanner was missing, failed or timed out: such a scan never gets
    # the top grade.
    complete: Mapped[bool] = mapped_column(default=False)
    # Profile "owned": the scan's score (0-100), its verdict the letter grade. Profile
    # "ha": the verdict is Barkley's dog words, from the readings; the score its capability
    # score (what the code openly uses, not a judgment), which it stopped giving with 0.15.1.
    # Whether a scan has a result is `rated`, never the score.
    score: Mapped[int | None] = mapped_column(default=None)
    verdict: Mapped[str | None] = mapped_column(String(100), default=None)
    # Profile "ha": Barkley's Threat and Exposure readings (scentry/readings.py), what
    # an app is judged by. None: not worked out yet; {"error": ...}: Barkley couldn't.
    readings: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    # The scan-logic key of the Barkley that made the report: when the installed Barkley
    # has another, it would find something else, and the version is scanned again.
    logic: Mapped[str | None] = mapped_column(String(100), default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    scanner_runs: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    report: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None, deferred=True)
    # Set by the notifier once it has looked at a finished scan: "sent", "quiet"
    # (nothing worth a message), or "stale" (finished too long ago to announce).
    notice: Mapped[str | None] = mapped_column(String(10), default=None, index=True)
    # Set by the ai service once it has looked at a finished scan for a review it wasn't
    # asked for (Target.ai_review): "asked", "same" (as the scan before, which has one),
    # "off", "skip" (nothing to review) or "stale" (finished too long ago).
    ai_auto: Mapped[str | None] = mapped_column(String(10), default=None, index=True)

    # "scan", or "recheck": made by asking OSV again about an earlier scan's packages
    # (recheck_of) after its advisories changed. Its code wasn't fetched again.
    kind: Mapped[str] = mapped_column(String(10), default="scan", server_default="scan")
    recheck_of: Mapped[int | None] = mapped_column(default=None)
    # The same scan in Barkley's own store on the runner, which keeps the packages it
    # resolved: what an advisory re-check asks about. None: can't be re-checked
    # (advisories_error says why, when a re-check found that out).
    barkley_id: Mapped[int | None] = mapped_column(default=None)
    advisories_checked_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    advisories_next_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    advisories_error: Mapped[str | None] = mapped_column(Text, default=None)
    # What changed since diff_from (another scan of this target): Barkley's comparison.
    diff_from: Mapped[int | None] = mapped_column(default=None)
    diff: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None, deferred=True)
    # Barkley's plain words for `report` (scanners/barkley_plain.py): each rule explained,
    # what the app can do inside Home Assistant, its privacy notes. None: not asked yet;
    # {"error": ...}: Barkley couldn't say.
    plain: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None, deferred=True)

    target: Mapped[Target] = relationship(back_populates="scans")

    @hybrid_property
    def rated(self) -> bool:
        """Done, with a result: a repository's score, or an app's report from Barkley (whose
        readings may still be missing). Not so when Barkley failed."""
        return self.status == "done" and (self.score is not None or self.report is not None)

    @rated.inplace.expression
    @classmethod
    def _rated(cls) -> ColumnElement[bool]:
        return and_(cls.status == "done", or_(cls.score.is_not(None), cls.report.is_not(None)))

    @property
    def headline(self) -> list[dict[str, Any]]:
        """The changes in the comparison that matter, most important first."""
        d = self.diff or {}
        cut = d.get("headline_rank", 40)
        top = [c for c in d.get("changes") or [] if isinstance(c, dict) and
               isinstance(c.get("rank"), int) and c["rank"] >= cut]  # fmt: skip
        return top[:12]


class Finding(Base):
    """One issue in one target, identified by a fingerprint that survives rescans."""

    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("target_id", "fingerprint"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    scanner: Mapped[str] = mapped_column(String(50))
    rule_id: Mapped[str] = mapped_column(String(300))
    title: Mapped[str] = mapped_column(String(300))
    message: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10))  # as its rule's setting says, if set
    # As the scanner reported it: a rule's setting (RuleSetting.severity) can change
    # `severity` for every repository, and this is what's left when it no longer does.
    reported_severity: Mapped[str | None] = mapped_column(String(10), default=None)
    category: Mapped[str] = mapped_column(String(50), default="")
    # What it's about: "security", "bug" (code that fails, or is slow) or "quality" (style,
    # upkeep). A bug costs the grade a quarter of its points, quality none (findings.WEIGHTS).
    kind: Mapped[str] = mapped_column(String(10), default="security",
                                      server_default="security")  # fmt: skip
    file: Mapped[str | None] = mapped_column(String(1000), default=None)
    line: Mapped[int | None] = mapped_column(default=None)
    evidence: Mapped[str | None] = mapped_column(Text, default=None)  # untrusted text
    # How sure the scanner is that its rule found a real problem: "high", "medium" or
    # "low", in its own words (Semgrep, Bandit, zizmor). None: it doesn't say.
    confidence: Mapped[str | None] = mapped_column(String(10), default=None)
    # A known vulnerability's ids, grouped per vulnerability, and its package (RawFinding).
    vulns: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    # Reports only vulnerabilities that finding already reports (another scanner, or
    # another id for the same one): shown, but counted and announced once, there.
    same_as: Mapped[int | None] = mapped_column(default=None)
    # What the scanner says about its rule, beyond this result: {"about": text, "url":
    # its documentation (https)}. Untrusted text, like the rest.
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)

    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    first_seen_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    last_seen_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    last_seen_scan_id: Mapped[int | None] = mapped_column(default=None)
    opened_scan_id: Mapped[int | None] = mapped_column(default=None)  # found or reopened by
    fixed_at: Mapped[datetime.datetime | None] = mapped_column(default=None)

    suppression_reason: Mapped[str | None] = mapped_column(String(50), default=None)
    suppression_note: Mapped[str | None] = mapped_column(Text, default=None)
    suppressed_by: Mapped[str | None] = mapped_column(String(200), default=None)
    suppressed_until: Mapped[datetime.datetime | None] = mapped_column(default=None)
    # Suppressed as one of a rule's findings in some files (a RuleSuppression's id), not
    # on its own; removing that suppression opens it again.
    rule_suppression_id: Mapped[int | None] = mapped_column(default=None)

    target: Mapped[Target] = relationship(back_populates="findings")


class AdminPassword(Base):
    """The admin's password once it's set in the portal or by `scentry reset-password`
    (one row, id 1), as a scrypt hash: see passwords.py. While there's none, it's
    SCENTRY_ADMIN_PASSWORD."""

    __tablename__ = "admin_password"

    id: Mapped[int] = mapped_column(primary_key=True)
    hash: Mapped[str] = mapped_column(String(300))
    set_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    set_by: Mapped[str] = mapped_column(String(20))  # "portal" or "command"


class RuleSetting(Base):
    """What the admin decided about a scanner's rule for every repository: its findings'
    severity (None: as the scanner reports it), or the rule turned off, which suppresses
    each of its findings until it's on again. A note says why. A Home Assistant target's
    findings aren't changed: Barkley's readings grade those."""

    __tablename__ = "rule_settings"
    __table_args__ = (UniqueConstraint("scanner", "rule_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    scanner: Mapped[str] = mapped_column(String(50))
    rule_id: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str | None] = mapped_column(String(10), default=None)
    off: Mapped[bool] = mapped_column(default=False)
    note: Mapped[str] = mapped_column(Text)
    changed_by: Mapped[str] = mapped_column(String(200))
    changed_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)


class RuleSuppression(Base):
    """One scanner rule suppressed in a target's files that match a pattern: the open
    findings it matches when it's made, and each finding a scan opens there later, until
    it expires. A finding reopened by hand stays open."""

    __tablename__ = "rule_suppressions"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    scanner: Mapped[str] = mapped_column(String(50))
    rule_id: Mapped[str] = mapped_column(String(300))
    pattern: Mapped[str] = mapped_column(String(500))  # findings.path_pattern()
    reason: Mapped[str] = mapped_column(String(50))
    note: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    until: Mapped[datetime.datetime | None] = mapped_column(default=None)

    def active(self, now: datetime.datetime) -> bool:
        return self.until is None or self.until > now


class HassSync(Base):
    """Status of the Home Assistant sync (one row), shown on the portal's front page.
    The portal also uses it to ask the sync for an immediate run."""

    __tablename__ = "hass_sync"

    id: Mapped[int] = mapped_column(primary_key=True)
    last_attempt_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    last_ok_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    ha_version: Mapped[str | None] = mapped_column(String(40), default=None)
    source: Mapped[str | None] = mapped_column(String(60), default=None)  # which command
    listening: Mapped[bool] = mapped_column(default=False)  # subscribed to install events
    installed: Mapped[int] = mapped_column(default=0)
    skipped: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    requested_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    catalog_size: Mapped[int] = mapped_column(default=0, server_default="0")
    catalog_at: Mapped[datetime.datetime | None] = mapped_column(default=None)


class CatalogItem(Base):
    """One integration or card in the Home Assistant Marketplace, as the hass-sync service
    last read it: what the portal searches. Every text field is the publisher's own."""

    __tablename__ = "catalog"

    id: Mapped[int] = mapped_column(primary_key=True)
    repo: Mapped[str] = mapped_column(String(201), unique=True)  # owner/name, validated
    kind: Mapped[str] = mapped_column(String(20))  # integration | card
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[str | None] = mapped_column(String(100), default=None)  # would install
    stars: Mapped[int] = mapped_column(default=0)
    downloads: Mapped[int | None] = mapped_column(default=None)
    installed: Mapped[bool] = mapped_column(default=False)
    seen_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)


class AiNote(Base):
    """A model's explanation of one finding, or review of one scan: asked for in the portal,
    written by the ai service. One per model (slot) asked; asking again replaces it. And
    one more for each of the admin's own prompts asked about it (prompt_id).
    `result` is model output about untrusted text: shown, never acted on."""

    __tablename__ = "ai_notes"
    __table_args__ = (UniqueConstraint("kind", "subject_id", "slot", "prompt_id",
                                       name="uq_ai_notes_subject_slot_prompt"),)  # fmt: skip

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # "finding" | "scan"
    subject_id: Mapped[int] = mapped_column()  # the finding's or the scan's id
    # Which of the models set up answers it: 1 (SCENTRY_AI_*), 2 (SCENTRY_AI_2_*) or 3.
    slot: Mapped[int] = mapped_column(default=1, server_default="1")
    # 0: the explanation or review itself. Else the admin's own prompt it answers (a
    # Prompt's id), and which version of it was sent.
    prompt_id: Mapped[int] = mapped_column(default=0, server_default="0")
    prompt_version: Mapped[int | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(String(10), default="queued", index=True)
    requested_by: Mapped[str | None] = mapped_column(String(200), default=None)
    requested_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)
    # Why it failed; while it waits to be sent again, why the last try didn't go through.
    error: Mapped[str | None] = mapped_column(Text, default=None)
    tries: Mapped[int] = mapped_column(default=0, server_default="0")  # sent, unanswered
    model: Mapped[str | None] = mapped_column(String(100), default=None)  # that answered
    input_tokens: Mapped[int | None] = mapped_column(default=None)
    output_tokens: Mapped[int | None] = mapped_column(default=None)
    # Its answer before this one, kept when it was asked again: {"result", "model", "at"}.
    # Two answers that agree can back a suggestion (suggest.py), one model's two included.
    earlier: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)


class AiDismissal(Base):
    """A suggestion made from the models' answers that a person turned down (suggest.py):
    a finding's (finding_id), or a rule's in some of a target's files (scanner, rule_id).
    It isn't made again until two answers given since then agree on it."""

    __tablename__ = "ai_dismissals"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), index=True)
    finding_id: Mapped[int | None] = mapped_column(default=None)
    scanner: Mapped[str | None] = mapped_column(String(50), default=None)
    rule_id: Mapped[str | None] = mapped_column(String(300), default=None)
    dismissed_by: Mapped[str] = mapped_column(String(200))
    dismissed_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)


class AiState(Base):
    """Status of one model the ai service can ask, for the portal: whether to offer it.
    One row per slot (the id): 1 for SCENTRY_AI_*, 2 for SCENTRY_AI_2_*, 3. Never holds
    an API key."""

    __tablename__ = "ai_state"

    id: Mapped[int] = mapped_column(primary_key=True)
    configured: Mapped[bool] = mapped_column(default=False)  # a model is set up
    provider: Mapped[str | None] = mapped_column(String(20), default=None)  # anthropic...
    model: Mapped[str | None] = mapped_column(String(100), default=None)
    daily_limit: Mapped[int] = mapped_column(default=0)  # 0: none
    # It runs on this machine or network (ai_providers.is_local): a repository kept to
    # local models (Target.ai_models) may be sent to it, and nothing is scrubbed.
    local: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Slot 1's row: SCENTRY_AI_AUTO_REVIEW, the models that review each new scan unasked
    # ("off", "all", "1", "2", "3") unless a target says otherwise. Shown in the portal.
    auto_review: Mapped[str] = mapped_column(String(10), default="off", server_default="off")
    day: Mapped[str | None] = mapped_column(String(10), default=None)  # UTC date of `used`
    used: Mapped[int] = mapped_column(default=0)  # requests sent that day
    seen_at: Mapped[datetime.datetime | None] = mapped_column(default=None)  # heartbeat
    error: Mapped[str | None] = mapped_column(Text, default=None)  # the last failed request
    error_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    # It turned down the last request (overloaded, over a quota): not asked before then.
    wait_until: Mapped[datetime.datetime | None] = mapped_column(default=None)


class Prompt(Base):
    """What the AI's models are told, as the admin set it in the portal (prompts.py).

    kind "builtin": one of Scentry's own texts (`key`), changed; while `enabled` is false
    (or there's no row), Scentry's own is sent. "note": said to the model about findings
    of a scanner's rule (`scanner`, `rule`). "ask": a prompt of the admin's own, run on a
    finding or a scan (`subject`) when asked for."""

    __tablename__ = "prompts"

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))  # builtin | note | ask
    key: Mapped[str | None] = mapped_column(String(40), unique=True, default=None)
    name: Mapped[str] = mapped_column(String(100))
    body: Mapped[str] = mapped_column(Text)
    version: Mapped[int] = mapped_column(default=1)  # one more each time the body changes
    enabled: Mapped[bool] = mapped_column(default=True)
    scanner: Mapped[str | None] = mapped_column(String(50), default=None)  # None: any
    rule: Mapped[str | None] = mapped_column(String(300), default=None)  # * matches anything
    subject: Mapped[str | None] = mapped_column(String(10), default=None)  # finding|scan|both
    # kind "builtin": a hash of Scentry's own text when this one was written, to say so
    # when a newer Scentry has changed its own since.
    base: Mapped[str | None] = mapped_column(String(64), default=None)
    changed_by: Mapped[str] = mapped_column(String(200))
    changed_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)

    versions: Mapped[list[PromptVersion]] = relationship(
        cascade="all, delete-orphan", order_by="PromptVersion.version.desc()"
    )


class PromptVersion(Base):
    """A prompt's text as it was saved, each version kept to read or go back to."""

    __tablename__ = "prompt_versions"
    __table_args__ = (UniqueConstraint("prompt_id", "version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    prompt_id: Mapped[int] = mapped_column(ForeignKey("prompts.id"), index=True)
    version: Mapped[int]
    body: Mapped[str] = mapped_column(Text)
    changed_by: Mapped[str] = mapped_column(String(200))
    changed_at: Mapped[datetime.datetime] = mapped_column(default=utcnow)


class ScannerState(Base):
    """One scanner, for the portal's Scanners page: whether it's on, the version in the
    runner's image and the newest released (both noted by the runner: scanner_state.py)."""

    __tablename__ = "scanner_state"

    name: Mapped[str] = mapped_column(String(50), primary_key=True)
    # Turned off in the portal: not run on repositories, its findings suppressed.
    off: Mapped[bool] = mapped_column(default=False, server_default=false())
    changed_by: Mapped[str | None] = mapped_column(String(200), default=None)
    changed_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    # Off in the runner's settings (SCENTRY_DISABLED_SCANNERS), which the portal can't change.
    env_off: Mapped[bool] = mapped_column(default=False, server_default=false())
    installed: Mapped[str | None] = mapped_column(String(60), default=None)
    problem: Mapped[str | None] = mapped_column(Text, default=None)  # why it can't be run
    probed_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    latest: Mapped[str | None] = mapped_column(String(60), default=None)
    latest_at: Mapped[datetime.datetime | None] = mapped_column(default=None)  # released
    latest_error: Mapped[str | None] = mapped_column(Text, default=None)
    checked_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    requested_at: Mapped[datetime.datetime | None] = mapped_column(default=None)  # Check now


class RunnerState(Base):
    """The runner's sign of life (one row), for the portal to say when nothing scans."""

    __tablename__ = "runner_state"

    id: Mapped[int] = mapped_column(primary_key=True)
    seen_at: Mapped[datetime.datetime | None] = mapped_column(default=None)  # heartbeat


class NotifyState(Base):
    """Status of the notifier (one row), shown on the portal's front page. The portal
    also uses it to ask for a test message. Never holds the notification URLs."""

    __tablename__ = "notify_state"

    id: Mapped[int] = mapped_column(primary_key=True)
    services: Mapped[int] = mapped_column(default=0)  # usable URLs; 0 = notifications off
    invalid_urls: Mapped[int] = mapped_column(default=0)  # URLs Apprise couldn't read
    seen_at: Mapped[datetime.datetime | None] = mapped_column(default=None)  # heartbeat
    last_sent_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    error: Mapped[str | None] = mapped_column(Text, default=None)  # the last failed send
    error_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    failures: Mapped[int] = mapped_column(default=0)  # sends failed in a row
    test_requested_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    test_done_at: Mapped[datetime.datetime | None] = mapped_column(default=None)
    test_ok: Mapped[bool | None] = mapped_column(default=None)
    # The Home Assistant sync has been failing since then; alerted once per outage.
    hass_failing_since: Mapped[datetime.datetime | None] = mapped_column(default=None)
    hass_alerted: Mapped[bool] = mapped_column(default=False)
    # The notifier's SCENTRY_NOTIFY_* defaults, for the portal to show next to each
    # target's overrides (the portal isn't given those settings). No secrets.
    defaults: Mapped[dict[str, Any] | None] = mapped_column(JSON, default=None)


class LogEntry(Base):
    """One message from a service's log, for the portal's Log page (logs.py)."""

    __tablename__ = "log_entries"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime.datetime] = mapped_column(index=True)
    service: Mapped[str] = mapped_column(String(20))  # web, runner, hass-sync, notify, ai
    level: Mapped[int]  # Python logging's: 20 info, 30 warning, 40 error, 50 critical
    logger: Mapped[str] = mapped_column(String(100))  # e.g. scentry.pipeline
    message: Mapped[str] = mapped_column(Text)  # with a traceback, if there was one
