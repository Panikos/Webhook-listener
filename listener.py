#!/usr/bin/env python3
"""
AgentRegister Webhook Listener — Mock receiver for testing webhook subscriptions.

Usage:
    python listener.py                          # default port 9090
    python listener.py --port 8888              # custom port
    python listener.py --secret my-hmac-key     # verify HMAC signatures
    python listener.py --fail-rate 0.3          # simulate 30% failure rate
    python listener.py --delay 2.5              # simulate 2.5s latency
    python listener.py --status 500             # always return 500 (test retries)

Then subscribe in AgentRegister:
    POST /api/v1/studies/{study_id}/webhooks
    {
        "url": "http://localhost:9090/webhook",
        "event_types": ["risk.created", "signal.created", "kri.breach"],
        "secret": "my-hmac-key",
        "description": "Local test listener"
    }
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------
received_events: list[dict[str, Any]] = []
app = Flask(__name__)
console = Console()

# CLI args (set in main)
SHARED_SECRET: str | None = None
FAIL_RATE: float = 0.0
FORCED_STATUS: int | None = None
RESPONSE_DELAY: float = 0.0
LOG_FILE: Path | None = None


# ---------------------------------------------------------------------------
# HMAC verification
# ---------------------------------------------------------------------------
def verify_signature(payload_bytes: bytes, signature_header: str | None, secret: str) -> bool:
    """Verify X-Webhook-Signature-256 header against payload."""
    if not signature_header:
        return False
    # Header format: sha256=<hex>
    if not signature_header.startswith("sha256="):
        return False
    expected = signature_header[7:]
    computed = hmac.new(
        secret.encode("utf-8"),
        payload_bytes,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(computed, expected)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/webhook", methods=["POST"])
def receive_webhook() -> tuple[Response, int]:
    """Main webhook receiver endpoint."""
    received_at = datetime.now(timezone.utc).isoformat()
    payload_bytes = request.get_data()

    # ---- Signature verification ----
    sig_ok = None
    if SHARED_SECRET:
        sig_header = request.headers.get("X-Webhook-Signature-256")
        sig_ok = verify_signature(payload_bytes, sig_header, SHARED_SECRET)

    # ---- Parse payload ----
    try:
        body = json.loads(payload_bytes)
    except json.JSONDecodeError:
        body = {"_raw": payload_bytes.decode("utf-8", errors="replace")}

    # ---- Record event ----
    event_record = {
        "seq": len(received_events) + 1,
        "received_at": received_at,
        "event_type": request.headers.get("X-Webhook-Event", "unknown"),
        "delivery_id": request.headers.get("X-Webhook-Delivery-Id", "unknown"),
        "signature_valid": sig_ok,
        "headers": dict(request.headers),
        "body": body,
    }
    received_events.append(event_record)

    # ---- Log to file ----
    if LOG_FILE:
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(event_record, default=str) + "\n")

    # ---- Pretty-print to console ----
    _print_event(event_record)

    # ---- Simulate failures ----
    if FORCED_STATUS:
        return jsonify({"status": "forced-error"}), FORCED_STATUS

    if FAIL_RATE > 0 and random.random() < FAIL_RATE:
        status = random.choice([500, 502, 503])
        console.print(f"  [red]>> Simulated failure: returning {status}[/red]")
        return jsonify({"status": "simulated-error"}), status

    # ---- Simulate latency ----
    if RESPONSE_DELAY > 0:
        time.sleep(RESPONSE_DELAY)

    return jsonify({"status": "received", "seq": event_record["seq"]}), 200


@app.route("/events", methods=["GET"])
def list_events() -> tuple[Response, int]:
    """Browse received events (JSON). Query params: ?limit=N&event_type=X"""
    limit = request.args.get("limit", 50, type=int)
    event_type = request.args.get("event_type")

    events = received_events
    if event_type:
        events = [e for e in events if e["event_type"] == event_type]

    return jsonify({
        "total": len(events),
        "showing": min(limit, len(events)),
        "events": events[-limit:],
    }), 200


@app.route("/events/clear", methods=["POST"])
def clear_events() -> tuple[Response, int]:
    """Clear all received events."""
    count = len(received_events)
    received_events.clear()
    console.print(f"[yellow]Cleared {count} events[/yellow]")
    return jsonify({"cleared": count}), 200


@app.route("/events/summary", methods=["GET"])
def event_summary() -> tuple[Response, int]:
    """Summary counts by event_type."""
    counts: dict[str, int] = {}
    for e in received_events:
        et = e["event_type"]
        counts[et] = counts.get(et, 0) + 1
    return jsonify({
        "total": len(received_events),
        "by_event_type": counts,
    }), 200


@app.route("/health", methods=["GET"])
def health() -> tuple[Response, int]:
    """Health check — useful for verifying the listener is up."""
    return jsonify({
        "status": "ok",
        "events_received": len(received_events),
        "uptime_note": "Mock webhook listener for AgentRegister",
    }), 200


# ---------------------------------------------------------------------------
# Pretty printing
# ---------------------------------------------------------------------------
def _print_event(event: dict[str, Any]) -> None:
    sig_text = ""
    if event["signature_valid"] is True:
        sig_text = " [green]HMAC OK[/green]"
    elif event["signature_valid"] is False:
        sig_text = " [red]HMAC FAILED[/red]"

    header = Text.from_markup(
        f"[bold cyan]#{event['seq']}[/bold cyan]  "
        f"[bold yellow]{event['event_type']}[/bold yellow]"
        f"{sig_text}  "
        f"[dim]{event['received_at']}[/dim]"
    )

    body_json = json.dumps(event["body"], indent=2, default=str)
    syntax = Syntax(body_json, "json", theme="monokai", line_numbers=False)

    console.print()
    console.print(Panel(syntax, title=header, border_style="cyan", expand=False))


def _print_banner(port: int) -> None:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column(style="bold cyan")
    table.add_column()
    table.add_row("Webhook URL", f"http://localhost:{port}/webhook")
    table.add_row("Events list", f"http://localhost:{port}/events")
    table.add_row("Summary", f"http://localhost:{port}/events/summary")
    table.add_row("Clear events", f"POST http://localhost:{port}/events/clear")
    table.add_row("Health", f"http://localhost:{port}/health")
    if SHARED_SECRET:
        table.add_row("HMAC Secret", f"{SHARED_SECRET[:4]}{'*' * (len(SHARED_SECRET) - 4)}")
    if FAIL_RATE > 0:
        table.add_row("Fail rate", f"{FAIL_RATE:.0%}")
    if FORCED_STATUS:
        table.add_row("Forced status", str(FORCED_STATUS))
    if RESPONSE_DELAY > 0:
        table.add_row("Response delay", f"{RESPONSE_DELAY:.1f}s")

    console.print()
    console.print(Panel(
        table,
        title="[bold]AgentRegister Webhook Listener[/bold]",
        subtitle="[dim]Ctrl+C to stop[/dim]",
        border_style="green",
    ))
    console.print()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    global SHARED_SECRET, FAIL_RATE, FORCED_STATUS, RESPONSE_DELAY, LOG_FILE

    parser = argparse.ArgumentParser(
        description="Mock webhook listener for AgentRegister",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--port", type=int, default=9090, help="Port to listen on (default: 9090)")
    parser.add_argument("--secret", type=str, help="HMAC-SHA256 shared secret for signature verification")
    parser.add_argument("--fail-rate", type=float, default=0.0, help="Fraction of requests to fail (0.0-1.0)")
    parser.add_argument("--status", type=int, help="Force all responses to return this HTTP status")
    parser.add_argument("--delay", type=float, default=0.0, help="Artificial response delay in seconds")
    parser.add_argument("--log", type=str, help="Append events to this JSONL file")

    args = parser.parse_args()
    SHARED_SECRET = args.secret
    FAIL_RATE = args.fail_rate
    FORCED_STATUS = args.status
    RESPONSE_DELAY = args.delay
    LOG_FILE = Path(args.log) if args.log else None

    _print_banner(args.port)
    app.run(host="0.0.0.0", port=args.port, debug=False)


if __name__ == "__main__":
    main()
