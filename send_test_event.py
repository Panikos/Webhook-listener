#!/usr/bin/env python3
"""
Send a mock webhook event to the listener — for testing without AgentRegister running.

Usage:
    python send_test_event.py                              # send a risk.created event
    python send_test_event.py --event signal.escalated     # specific event type
    python send_test_event.py --secret test-secret-123     # include HMAC signature
    python send_test_event.py --url http://host:9090/webhook
    python send_test_event.py --all                        # send one of each event type
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import uuid
from datetime import datetime, timezone

import requests

SAMPLE_STUDY_ID = str(uuid.uuid4())

SAMPLE_PAYLOADS: dict[str, dict] = {
    "risk.created": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "risk.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "risk-service",
            "subject": f"study/{SAMPLE_STUDY_ID}/risk/{uuid.uuid4()}",
            "user_id": str(uuid.uuid4()),
            "risk_title": "Inadequate informed consent process",
            "category": "INFORMED_CONSENT",
            "severity": "HIGH",
            "likelihood": "MEDIUM",
            "impact": "Subject safety and data integrity",
        },
    },
    "signal.created": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "signal.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "signal-service",
            "subject": f"study/{SAMPLE_STUDY_ID}/signal/{uuid.uuid4()}",
            "signal_type": "KRI_THRESHOLD_BREACH",
            "kri_name": "Screen Failure Rate",
            "site_id": "SITE-042",
            "current_value": 0.45,
            "threshold": 0.30,
            "direction": "ABOVE",
        },
    },
    "signal.escalated": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "signal.escalated",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "escalation-engine",
            "subject": f"study/{SAMPLE_STUDY_ID}/signal/{uuid.uuid4()}",
            "signal_type": "PERSISTENT_BREACH",
            "escalated_from": "MONITOR",
            "escalated_to": "STUDY_MANAGER",
            "reason": "KRI breach persisted > 14 days without action",
        },
    },
    "kri.breach": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "kri.breach",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "kri-compute",
            "kri_name": "Protocol Deviation Rate",
            "site_id": "SITE-007",
            "current_value": 0.12,
            "amber_threshold": 0.08,
            "red_threshold": 0.10,
            "breach_level": "RED",
        },
    },
    "ai.recommendation_created": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "ai.recommendation_created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "ai-governance",
            "recommendation_type": "SIGNAL_TRIAGE",
            "model_version": "claude-opus-4-6",
            "prompt_version": "v2.1",
            "confidence": 0.87,
            "recommendation": "Escalate to Medical Monitor — pattern matches historical SAE cluster",
            "requires_human_approval": True,
        },
    },
    "study.created": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "study.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "study-service",
            "study_title": "BEACON-3: Phase III Randomised Trial of BEA-101",
            "protocol_number": "BEA-101-003",
            "phase": "PHASE_III",
            "status": "DRAFT",
        },
    },
    "action.created": {
        "delivery_id": str(uuid.uuid4()),
        "event_type": "action.created",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "study_id": SAMPLE_STUDY_ID,
        "data": {
            "event_id": str(uuid.uuid4()),
            "source": "action-service",
            "action_title": "Conduct targeted SDV at SITE-007",
            "assigned_to": "CRA Lead",
            "priority": "HIGH",
            "due_date": "2026-04-01",
            "trigger": "KRI breach — Protocol Deviation Rate > RED threshold",
        },
    },
}


def compute_signature(payload: str, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def send_event(url: str, event_type: str, secret: str | None = None) -> None:
    payload = SAMPLE_PAYLOADS.get(event_type)
    if not payload:
        # Generate a generic payload for types without a sample
        payload = {
            "delivery_id": str(uuid.uuid4()),
            "event_type": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "study_id": SAMPLE_STUDY_ID,
            "data": {"event_id": str(uuid.uuid4()), "source": "test-sender"},
        }

    payload_json = json.dumps(payload, sort_keys=True, default=str)
    delivery_id = payload.get("delivery_id", str(uuid.uuid4()))

    headers = {
        "Content-Type": "application/json",
        "X-Webhook-Event": event_type,
        "X-Webhook-Delivery-Id": delivery_id,
    }
    if secret:
        sig = compute_signature(payload_json, secret)
        headers["X-Webhook-Signature-256"] = f"sha256={sig}"

    resp = requests.post(url, data=payload_json, headers=headers, timeout=15)
    status_icon = "+" if resp.status_code == 200 else "!"
    print(f"  [{status_icon}] {event_type:40s} -> {resp.status_code} {resp.text.strip()}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Send test webhook events")
    parser.add_argument("--url", default="http://localhost:9090/webhook")
    parser.add_argument("--event", default="risk.created", help="Event type to send")
    parser.add_argument("--secret", help="HMAC secret (must match listener)")
    parser.add_argument("--all", action="store_true", help="Send one of each sample event type")
    args = parser.parse_args()

    if args.all:
        print(f"Sending {len(SAMPLE_PAYLOADS)} sample events to {args.url}\n")
        for et in SAMPLE_PAYLOADS:
            send_event(args.url, et, args.secret)
    else:
        print(f"Sending {args.event} to {args.url}\n")
        send_event(args.url, args.event, args.secret)

    print("\nDone.")


if __name__ == "__main__":
    main()
