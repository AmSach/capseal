# Capseal

**Offline capability tokens for intermittently connected devices.**

Capseal issues compact HMAC-SHA256 tokens that let an edge device prove what it is allowed to do without calling an identity server. Tokens carry a subject, scopes, expiry, optional audience, and an optional bounded-use replay budget. The implementation uses only Python's standard library.

This is useful for field gateways, disaster-response kits, factory networks, and embedded devices that reconnect only occasionally.

## Quick start

```bash
export CAPSEAL_SECRET='replace-this-with-a-long-random-secret'
TOKEN=$(python3 capseal.py issue \
  --subject sensor-7 \
  --scope telemetry:write \
  --scope firmware:read \
  --audience gateway-1 \
  --ttl 900)
python3 capseal.py verify --token "$TOKEN" --scope telemetry:write --audience gateway-1
```

The verifier checks the signature, token lifetime, audience, and requested scope. It never makes a network request.

## Bounded-use tokens

The library exposes `ReplayGuard` for process-local one-time or limited-use capabilities:

```python
from capseal import ReplayGuard, issue_token, verify_token

secret = b"a-secret-at-least-16-bytes"
issued = issue_token(secret, "drone-3", ["upload:telemetry"], max_uses=2)
guard = ReplayGuard()
first = verify_token(issued["result"], secret, replay_guard=guard)
second = verify_token(issued["result"], secret, replay_guard=guard)
third = verify_token(issued["result"], secret, replay_guard=guard)
```

The first two verifications succeed; the third is rejected. `ReplayGuard` is intentionally in-memory. Persist the use counter in the device's own durable storage when a restart must not reset the budget.

## Token model

```text
cs1.<base64url header>.<base64url claims>.<base64url HMAC>
```

The signature covers the exact prefix, header, and claims. JSON is canonicalised before signing, so equivalent dictionaries cannot produce ambiguous signatures. The token is not encrypted; do not put secrets or personal data in claims.

## Verify locally

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile capseal.py
```

## Security boundaries

- Use a randomly generated secret of at least 16 bytes; 32 bytes is a sensible default.
- Rotate secrets by accepting old and new keys during a short migration window.
- Use `audience` to prevent a token issued for one gateway being accepted by another.
- Use `max_uses` with a durable replay store when one-time actions matter.
- Capseal provides authorisation evidence, not transport encryption or device identity proof.

## Licence

MIT.
