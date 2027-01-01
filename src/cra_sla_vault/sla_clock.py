"""Regulation (EU) 2024/2847 Article 14 SLA clocks and SHA-256 tamper-evident audit chain."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any

GENESIS_HASH = "0" * 64


class IncidentType(str, Enum):
    ACTIVELY_EXPLOITED_VULNERABILITY = "actively_exploited_vulnerability"
    SEVERE_INCIDENT = "severe_incident"


def parse_utc(ts: str | datetime) -> datetime:
    """Parse an ISO-8601 timestamp or datetime and normalize to UTC."""
    if isinstance(ts, datetime):
        dt = ts
    else:
        raw = ts.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class SlaDeadline:
    stage: str
    legal_basis: str
    due_utc: str
    provisional: bool = False
    submitted_utc: str | None = None

    def status_at(self, now: str | datetime) -> str:
        if self.submitted_utc:
            submitted_dt = parse_utc(self.submitted_utc)
            due_dt = parse_utc(self.due_utc)
            return "SUBMITTED_ON_TIME" if submitted_dt <= due_dt else "SUBMITTED_LATE"
        now_dt = parse_utc(now)
        due_dt = parse_utc(self.due_utc)
        remaining = (due_dt - now_dt).total_seconds()
        if remaining < 0:
            return "BREACHED"
        if remaining <= 6 * 3600:
            return "WARNING_LT_6H"
        return "ON_TRACK"

    def remaining_seconds(self, now: str | datetime) -> int:
        return int((parse_utc(self.due_utc) - parse_utc(now)).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SlaSchedule:
    incident_id: str
    incident_type: IncidentType
    awareness_utc: str
    early_warning_24h: SlaDeadline
    notification_72h: SlaDeadline
    final_report: SlaDeadline

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "incident_type": self.incident_type.value,
            "awareness_utc": self.awareness_utc,
            "deadlines": [
                self.early_warning_24h.to_dict(),
                self.notification_72h.to_dict(),
                self.final_report.to_dict(),
            ],
        }


def compute_article_14_deadlines(
    incident_id: str,
    awareness_utc: str | datetime,
    incident_type: IncidentType = IncidentType.ACTIVELY_EXPLOITED_VULNERABILITY,
    corrective_measure_available_utc: str | datetime | None = None,
    early_warning_submitted_utc: str | datetime | None = None,
    notification_submitted_utc: str | datetime | None = None,
    final_report_submitted_utc: str | datetime | None = None,
) -> SlaSchedule:
    """Compute statutory Regulation (EU) 2024/2847 Article 14 deadlines."""
    aware_dt = parse_utc(awareness_utc)
    early_due = aware_dt + timedelta(hours=24)
    notif_due = aware_dt + timedelta(hours=72)

    if incident_type == IncidentType.ACTIVELY_EXPLOITED_VULNERABILITY:
        if corrective_measure_available_utc is not None:
            final_base = parse_utc(corrective_measure_available_utc)
            provisional = False
        else:
            final_base = aware_dt
            provisional = True
        final_due = final_base + timedelta(days=14)
        final_basis = "Regulation (EU) 2024/2847 Art. 14(2)(c) — 14 days after corrective measure availability"
    else:
        final_due = aware_dt + timedelta(days=30)
        provisional = False
        final_basis = "Regulation (EU) 2024/2847 Art. 14(4)(c) — 1 month (30 days) after incident notification"

    return SlaSchedule(
        incident_id=incident_id,
        incident_type=incident_type,
        awareness_utc=format_utc(aware_dt),
        early_warning_24h=SlaDeadline(
            stage="early_warning",
            legal_basis="Regulation (EU) 2024/2847 Art. 14(2)(a) / 14(4)(a) — 24 hours",
            due_utc=format_utc(early_due),
            submitted_utc=format_utc(parse_utc(early_warning_submitted_utc)) if early_warning_submitted_utc else None,
        ),
        notification_72h=SlaDeadline(
            stage="notification",
            legal_basis="Regulation (EU) 2024/2847 Art. 14(2)(b) / 14(4)(b) — 72 hours",
            due_utc=format_utc(notif_due),
            submitted_utc=format_utc(parse_utc(notification_submitted_utc)) if notification_submitted_utc else None,
        ),
        final_report=SlaDeadline(
            stage="final_report",
            legal_basis=final_basis,
            due_utc=format_utc(final_due),
            provisional=provisional,
            submitted_utc=format_utc(parse_utc(final_report_submitted_utc)) if final_report_submitted_utc else None,
        ),
    )


def _compute_event_hash(
    seq: int,
    incident_id: str,
    event_type: str,
    timestamp_utc: str,
    actor: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "incident_id": incident_id,
            "event_type": event_type,
            "timestamp_utc": timestamp_utc,
            "actor": actor,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    incident_id: str
    event_type: str
    timestamp_utc: str
    actor: str
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SlaAuditChain:
    """Append-only SHA-256 hash chain proving CRA Article 14 awareness and submission timelines."""

    def __init__(self, incident_id: str, events: list[AuditEvent] | None = None) -> None:
        self.incident_id = incident_id
        self._events: list[AuditEvent] = list(events or [])

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        return tuple(self._events)

    @property
    def tip_hash(self) -> str:
        return self._events[-1].event_hash if self._events else GENESIS_HASH

    def append(
        self,
        event_type: str,
        timestamp_utc: str | datetime,
        actor: str,
        payload: dict[str, Any],
    ) -> AuditEvent:
        seq = len(self._events) + 1
        ts_str = format_utc(parse_utc(timestamp_utc))
        prev = self.tip_hash
        digest = _compute_event_hash(
            seq=seq,
            incident_id=self.incident_id,
            event_type=event_type,
            timestamp_utc=ts_str,
            actor=actor,
            payload=payload,
            prev_hash=prev,
        )
        ev = AuditEvent(
            seq=seq,
            incident_id=self.incident_id,
            event_type=event_type,
            timestamp_utc=ts_str,
            actor=actor,
            payload=payload,
            prev_hash=prev,
            event_hash=digest,
        )
        self._events.append(ev)
        return ev

    def verify_chain(self) -> tuple[bool, str]:
        expected_prev = GENESIS_HASH
        for idx, ev in enumerate(self._events, start=1):
            if ev.seq != idx:
                return False, f"Sequence mismatch at index {idx}: got {ev.seq}"
            if ev.incident_id != self.incident_id:
                return False, f"Incident ID mismatch at seq {idx}: got {ev.incident_id}"
            if ev.prev_hash != expected_prev:
                return False, f"Broken prev_hash link at seq {idx}"
            recomputed = _compute_event_hash(
                seq=ev.seq,
                incident_id=ev.incident_id,
                event_type=ev.event_type,
                timestamp_utc=ev.timestamp_utc,
                actor=ev.actor,
                payload=ev.payload,
                prev_hash=ev.prev_hash,
            )
            if ev.event_hash != recomputed:
                return False, f"Tampered event_hash detected at seq {idx}"
            expected_prev = ev.event_hash
        return True, f"Verified {len(self._events)} events (tip={expected_prev[:12]}...)"

    def to_json(self) -> str:
        return json.dumps(
            {
                "incident_id": self.incident_id,
                "tip_hash": self.tip_hash,
                "events": [ev.to_dict() for ev in self._events],
            },
            indent=2,
            ensure_ascii=False,
        )

    @classmethod
    def from_json(cls, raw: str) -> SlaAuditChain:
        data = json.loads(raw)
        events = [AuditEvent(**item) for item in data.get("events", [])]
        return cls(incident_id=data["incident_id"], events=events)
