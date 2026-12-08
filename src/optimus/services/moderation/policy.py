"""Pure moderation policy engine.

Given a guild's configuration, a detection verdict and confidence, and the
uploader's context, decide *what should happen*. This module is deliberately
free of Discord, Redis, and database concerns so the full decision matrix is
unit-testable.

Two independent confidence thresholds are honoured:

* ``mod_queue_threshold`` -- at/above this, a detection is surfaced to human
  moderators (``Decision.MOD_QUEUE``). A match against the server's own
  blocklist (SCAM or AMBIGUOUS) is surfaced even below it.
* ``auto_act_threshold`` -- at/above this, the guild's configured action is
  applied automatically (``Decision.AUTO_ACT``). A match against the server's
  own blocklist whose OCR/QR risk finding is at/above it (critical) is acted
  on too, whatever the hash confidence: two independent signals.

``auto_act_threshold`` must be >= ``mod_queue_threshold``; auto-action always
implies the detection also clears the queue bar.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from optimus.contracts.events import Action, Verdict, VerdictEvent
from optimus.shared.matching import risk_confidence


class Decision(StrEnum):
    """The disposition of a detection before privilege checks."""

    NONE = "none"
    MOD_QUEUE = "mod_queue"
    AUTO_ACT = "auto_act"


@dataclass(frozen=True, slots=True)
class PolicyInput:
    """Everything the policy engine needs to decide on one detection."""

    verdict: Verdict
    confidence: float
    #: The guild's configured action for an auto-acted scam.
    configured_action: Action
    mod_queue_threshold: float
    auto_act_threshold: float
    #: When true the guild only ever reports; never auto-acts (safe mode).
    safe_mode: bool = False
    #: True when the match came from the shared *global* hash set rather than
    #: this guild's own blocklist. Global entries are contributed by other
    #: communities, so they are never trusted to auto-act — they only surface
    #: a review card; a local moderator's Confirm makes them enforceable.
    global_match: bool = False
    #: True for a hash match against this server's own blocklist (not a
    #: member report or a risk scan). A SCAM or AMBIGUOUS verdict on it always
    #: reaches a moderator, whatever its confidence: see :func:`decide`.
    own_list_match: bool = False
    #: Confidence of the image's OCR/QR risk finding (0.0 for none).
    risk_confidence: float = 0.0


@dataclass(frozen=True, slots=True)
class PolicyOutcome:
    """The decision and the action that should be carried out."""

    decision: Decision
    action: Action
    reason: str


#: Reason for an own-list match acted on because its risk finding clears the
#: auto-act bar. The card says so, since the hash confidence shown is lower.
MATCH_AND_RISK = "match_and_risk"

#: Reason for a near match that clears the queue bar but not the auto-act bar.
#: The coordinator's spread-across-channels rule keys on it, so it is shared.
QUEUED_FOR_REVIEW = "queued_for_review"


#: Verdicts the policy can queue or act on; the rest are dropped.
SUSPECT_VERDICTS = (Verdict.SCAM, Verdict.AMBIGUOUS)


def _decidable(verdict: Verdict) -> bool:
    return verdict in SUSPECT_VERDICTS


def decide(inp: PolicyInput) -> PolicyOutcome:
    """Map a verdict + confidence + guild config onto a moderation outcome."""
    if inp.auto_act_threshold < inp.mod_queue_threshold:
        raise ValueError("auto_act_threshold must be >= mod_queue_threshold")

    if not _decidable(inp.verdict):
        return PolicyOutcome(Decision.NONE, Action.NONE, f"verdict_{inp.verdict.value}")

    # Confidence falls from 1.0 at distance 0 to 0 at the edge of the
    # ambiguous band, so a hash inside the match threshold can score as low
    # as ~0.25 and an AMBIGUOUS one never reaches ~0.33. A match against
    # this server's own list is never dropped, SCAM or AMBIGUOUS: it gets a
    # card, and the spread rule can act on it (an edited copy of a listed
    # scam). AMBIGUOUS never auto-acts on its own (see ``auto`` below).
    if inp.confidence < inp.mod_queue_threshold and not inp.own_list_match:
        return PolicyOutcome(Decision.NONE, Action.NONE, "below_queue_threshold")

    # Zero trust across communities: a hash promoted by *other* servers'
    # moderators is enough to ask this server's moderators, never enough to
    # delete or ban here. This single rule is what makes a poisoned global
    # entry worthless — its maximum blast radius is one spurious review card.
    if inp.global_match:
        return PolicyOutcome(Decision.MOD_QUEUE, Action.REPORT_ONLY, "global_match_review_only")

    # At/above the queue bar. Decide whether it also clears the auto-act bar:
    # a strong SCAM match, or an own-list match (SCAM or AMBIGUOUS) whose risk
    # finding clears it -- a listed lookalike that also reads as phishing.
    auto = inp.confidence >= inp.auto_act_threshold and inp.verdict is Verdict.SCAM
    corroborated = inp.own_list_match and inp.risk_confidence >= inp.auto_act_threshold
    if not (auto or corroborated):
        return PolicyOutcome(Decision.MOD_QUEUE, Action.REPORT_ONLY, QUEUED_FOR_REVIEW)

    if inp.safe_mode:
        return PolicyOutcome(Decision.MOD_QUEUE, Action.REPORT_ONLY, "safe_mode_report_only")

    if inp.configured_action in (Action.NONE, Action.REPORT_ONLY):
        return PolicyOutcome(Decision.MOD_QUEUE, Action.REPORT_ONLY, "policy_report_only")

    reason = "auto_act" if auto else MATCH_AND_RISK
    return PolicyOutcome(Decision.AUTO_ACT, inp.configured_action, reason)


def own_list_match(event: VerdictEvent) -> bool:
    """Whether this is a hash match against the server's own blocklist."""
    return (
        event.reported_by is None
        and event.matched_source == "guild"
        and bool(event.matched_hash_id)
    )


def decide_event(
    event: VerdictEvent,
    *,
    configured_action: Action,
    mod_queue_threshold: float,
    auto_act_threshold: float,
    safe_mode: bool,
) -> PolicyOutcome:
    """:func:`decide` for one verdict: its match source sets how far it is trusted."""
    return decide(
        PolicyInput(
            verdict=event.verdict,
            confidence=event.confidence,
            configured_action=configured_action,
            mod_queue_threshold=mod_queue_threshold,
            auto_act_threshold=auto_act_threshold,
            safe_mode=safe_mode,
            global_match=event.matched_source == "global",
            own_list_match=own_list_match(event),
            risk_confidence=risk_confidence(event.ocr),
        )
    )
