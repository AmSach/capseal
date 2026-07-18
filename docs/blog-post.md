# I built Capseal for edge devices that cannot phone home

Most capability-token examples assume a healthy control plane. That assumption breaks in a factory basement, a disaster-response network, or an embedded device that wakes up only long enough to exchange telemetry.

I built **Capseal**, a zero-dependency Python library and CLI for issuing offline capability tokens. A token says who the recipient is, which scopes it has, when it expires, and optionally which gateway may accept it. A verifier can make the decision locally with one HMAC check—no DNS, database, OAuth round trip, or clock synchronisation service required.

## The design

Capseal uses a compact four-part token:

```text
cs1.<header>.<claims>.<signature>
```

The header and claims are canonical JSON encoded with URL-safe Base64. The signature is HMAC-SHA256 over the exact encoded prefix and claims. Claims include `sub`, `scp`, `iat`, `exp`, and a unique `jti`. Optional `aud` and `muse` fields add audience binding and a bounded replay budget.

The library returns the same result shape from every public operation: `success`, `error`, and `result`. That makes it straightforward to integrate into a serial protocol, a sensor agent, or a command-line workflow without exception-driven control flow at the boundary.

## Why not just use a JWT?

A standard JWT can work here, but Capseal deliberately keeps the edge use case visible. It has no dependency tree, no discovery endpoint, no implicit network calls, and a small API that can be audited alongside firmware tooling. It also makes bounded-use semantics explicit through `ReplayGuard`, instead of pretending that a signed expiry alone prevents replay.

## Example

```python
from capseal import ReplayGuard, issue_token, verify_token

secret = b"a-secret-at-least-16-bytes"
issued = issue_token(
    secret,
    "sensor-7",
    ["telemetry:write"],
    ttl_seconds=900,
    audience="gateway-1",
    max_uses=2,
)

guard = ReplayGuard()
accepted = verify_token(
    issued["result"],
    secret,
    required_scope="telemetry:write",
    audience="gateway-1",
    replay_guard=guard,
)
```

A third use is rejected after the two-use budget is consumed. In a production device, the counter should live in durable storage if power loss must not reset it.

## What it does not solve

Capseal does not encrypt claims, replace secure key provisioning, prove that a device is genuine, or provide a distributed revocation list. Those are separate problems. Its narrow job is to carry verifiable authorisation across an unreliable link, and to fail closed when the signature, audience, scope, lifetime, or replay budget is wrong.

The project is MIT-licensed and intentionally small enough to read in one sitting.
