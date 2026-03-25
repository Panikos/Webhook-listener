# AgentRegister Webhook Listener

Mock webhook receiver for testing AgentRegister webhook subscriptions locally.

## Quick Start

```bash
cd ~/Webhook_listener
pip install -r requirements.txt
python listener.py --secret test-secret-123
```

The listener starts on `http://localhost:9090/webhook`.

## Registering a Subscription

Open the AgentRegister UI and navigate to **System > Integrations** (`/system/integrations`):

1. Select your study from the dropdown
2. Click **Create Webhook**
3. Fill in:
   - **URL:** `http://localhost:9090/webhook`
   - **Secret:** `test-secret-123` (must match `--secret` flag)
   - **Description:** `Local test listener`
   - **Event types:** tick the events you want to observe
4. Submit

From that point, any matching domain events will appear in the listener terminal with
HMAC verification status, formatted JSON payload, and delivery metadata.

### Recommended event types for full coverage

Select all of these to observe the complete RBQM lifecycle:

- `risk.created` / `risk.updated` — risk CRUD and bulk status changes (including MCP tools)
- `signal.created` / `signal.escalated` — signal detection and escalation
- `action.created` / `action.completed` — corrective/preventive actions
- `kri.breach` / `kri.evaluation_created` — KRI threshold breaches and evaluations
- `qtl.breach` — quality tolerance limit breaches
- `study.created` / `study.status_changed` — study lifecycle
- `ai.recommendation_created` — when AI generates any recommendation (triage, RACT, CTQ, KRI, QTL, narrative, etc.)
- `ai.recommendation_reviewed` — when a human approves or rejects an AI recommendation
- `ai.entities_landed` — when approved recommendations create/update domain entities
- `submission.package_completed` / `golden_run.completed` — submission and validation events

## CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--port` | 9090 | Port to listen on |
| `--secret` | none | HMAC-SHA256 secret (must match AgentRegister subscription) |
| `--fail-rate` | 0.0 | Simulate failure rate (0.0-1.0) — tests retry logic |
| `--status` | none | Force all responses to this HTTP status — tests deactivation |
| `--delay` | 0.0 | Artificial response delay in seconds — tests timeout handling |
| `--log` | none | Append received events to a JSONL file |

## Testing Scenarios

```bash
# Basic — receive and display events with HMAC verification
python listener.py --secret test-secret-123

# Test retry logic — 50% of deliveries fail randomly (returns 500/502/503)
python listener.py --secret test-secret-123 --fail-rate 0.5

# Test timeout handling — respond after 12s (AgentRegister timeout is 10s)
python listener.py --secret test-secret-123 --delay 12

# Test auto-deactivation — always return 500 (subscription deactivates after 10 failures)
python listener.py --secret test-secret-123 --status 500

# Log everything to file for later analysis
python listener.py --secret test-secret-123 --log events.jsonl
```

## Listener Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/webhook` | Receives webhook deliveries from AgentRegister |
| GET | `/events` | List received events (`?limit=N&event_type=X`) |
| GET | `/events/summary` | Count by event type |
| POST | `/events/clear` | Clear all stored events |
| GET | `/health` | Health check |

## Standalone Testing (no AgentRegister needed)

`send_test_event.py` sends realistic sample events directly to the listener:

```bash
# Send one risk.created event
python send_test_event.py --secret test-secret-123

# Send a specific event type
python send_test_event.py --event kri.breach --secret test-secret-123

# Send one of each sample event type (7 events)
python send_test_event.py --all --secret test-secret-123
```

Sample event types included: `risk.created`, `signal.created`, `signal.escalated`,
`kri.breach`, `ai.recommendation_created`, `study.created`, `action.created`.

## How It Works

### Webhook delivery flow

```
AgentRegister domain event (e.g. risk.updated)
  -> EventBus.publish()
  -> webhook_event_bridge handler (maps domain event -> webhook event type)
  -> deliver_webhook() queries active subscriptions for the study
  -> HTTP POST to subscriber URL with JSON payload + headers
  -> This listener receives, verifies HMAC, pretty-prints to console
```

### HMAC signature verification

When a `--secret` is provided, the listener verifies the `X-Webhook-Signature-256`
header against the payload using HMAC-SHA256. The signature is computed as:

```
HMAC-SHA256(secret, json.dumps(payload, sort_keys=True))
```

The header format is `sha256=<hex_digest>`. A green `HMAC OK` or red `HMAC FAILED`
badge appears next to each received event.

### Delivery headers

AgentRegister sends these headers with each webhook delivery:

| Header | Description |
|--------|-------------|
| `X-Webhook-Event` | Event type (e.g. `risk.updated`) |
| `X-Webhook-Delivery-Id` | Unique delivery UUID |
| `X-Webhook-Signature-256` | `sha256=<hmac_hex>` (only if secret is configured) |
| `Content-Type` | `application/json` |

### Payload structure

```json
{
  "delivery_id": "uuid",
  "event_type": "risk.updated",
  "timestamp": "2026-03-21T10:30:00+00:00",
  "study_id": "uuid",
  "data": {
    "event_id": "uuid",
    "source": "risk-service",
    "subject": "study/{study_id}/risk/{risk_id}",
    "user_id": "user-or-system-identity",
    ...event-specific fields
  }
}
```

## Files

| File | Purpose |
|------|---------|
| `listener.py` | Flask webhook receiver with HMAC verification and rich console output |
| `send_test_event.py` | Standalone event sender for testing without AgentRegister running |
| `requirements.txt` | Python dependencies (flask, rich) |
