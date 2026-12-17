# UCP Idempotency Headers and Replay Guard Specification

Autonomous shopping agents retry timed-out HTTP requests across cross-border links. Without deterministic idempotency checks, retries create duplicate inventory holds, duplicate checkout sessions, or double-written orders.

This document specifies the wire headers, request body SHA-256 fingerprinting, and `409 Conflict` conflict detection rules used across stateful UCP `2026-08-25` and PAP `1.0` endpoints.

## 1. Endpoints Requiring `Idempotency-Key`

Require an `Idempotency-Key` header on every mutating route:

- `POST /ucp/v1/carts`
- `POST /ucp/v1/checkout-sessions`
- Internal merchant workbench execution endpoints (after explicit human confirmation)

Read-only routes such as `POST /ucp/v1/catalog/search` and `GET /ucp/v1/orders/{id}` do not mutate commerce state and do not require an idempotency key.

## 2. Required Request Headers

```http
POST /ucp/v1/checkout-sessions HTTP/1.1
Host: merchant.example.com
Poppy-Version: 1.0
Poppy-Session: <signed-session-jwt>
Poppy-Extensions: ucp=1
UCP-Agent: profile="https://agent.example/profile"
Request-Id: req_01J9Z8Q79A3F1B2C
Idempotency-Key: idem_550e8400-e29b-41d4-a716-446655440000
Content-Type: application/json
Accept: application/json
```

Header rules:

| Header | Purpose | Rejection Behavior |
| :--- | :--- | :--- |
| `Poppy-Version` | Enforces PAP wire compatibility (`1.0`). | `400 Bad Request` (`version_unsupported`) on unsupported major version. |
| `Poppy-Session` | Signed session JWT isolating buyer state. | `401 Unauthorized` on invalid signature, expired `exp`, or replayed `jti`. |
| `Poppy-Extensions` | Explicitly enables UCP commerce extension (`ucp=1`). | `400 Bad Request` when required on UCP mutation routes. |
| `UCP-Agent` | Identifies the calling agent profile URI. | `400 Bad Request` if malformed. |
| `Request-Id` | Per-attempt trace ID for logging and debugging (changes on each retry). | Generated server-side if omitted. |
| `Idempotency-Key` | Stable client key reused across retries of the exact same intent (UUIDv4 or opaque ASCII string, 16 to 128 chars). | `400 Bad Request` (`missing_idempotency_key`) when missing or malformed. |

## 3. Scope Partitioning and Request Body SHA-256 Fingerprint

Never index `Idempotency-Key` globally by itself. Partition the unique store key by tenant, buyer principal, method, and route:

```text
composite_key = (tenant_id, session_sub, http_method, route_path, idempotency_key)
```

Before executing business logic, canonicalize the parsed JSON request body (UTF-8, lexicographically sorted object keys, no insignificant whitespace) and compute a lowercase hex SHA-256 digest:

```text
request_fingerprint = sha256(canonical_json(request_body))
```

Store `request_fingerprint` atomically alongside the pending lock record.

## 4. State Machine and `409 Conflict` Handling

| Existing Record State | Fingerprint Check | Server Action | HTTP Status |
| :--- | :--- | :--- | :--- |
| None | N/A | Insert `in_progress` lock row, execute operation, persist response payload and status code, return result. | `200 OK` or `201 Created` |
| `completed` | Matches stored `request_fingerprint` | Return the exact stored status code and response body with header `Idempotency-Replayed: true`. | Stored status (`200` / `201`) |
| `completed` | Differs from stored `request_fingerprint` | Reject immediately without side effects. The caller reused a key for a modified payload. | `409 Conflict` |
| `in_progress` | Matches or differs | Reject concurrent duplicate while the first attempt is still running; include `Retry-After: 2`. | `409 Conflict` |

### Example `409 Conflict` Payload Mismatch Response

```http
HTTP/1.1 409 Conflict
Content-Type: application/json; charset=utf-8
Cache-Control: private, no-store

{
  "error": {
    "code": "idempotency_key_payload_mismatch",
    "message": "Idempotency-Key was already used with a different request payload.",
    "idempotency_key": "idem_550e8400-e29b-41d4-a716-446655440000"
  }
}
```

## 5. Retention Window, Cache Headers, and Order Uniqueness

1. **Idempotency record TTL:** Retain completed checkout and cart idempotency records for at least 24 hours (longer than the 15 to 30 minute `quote_snapshot.expires_at` window).
2. **No shared caching on stateful routes:** Emit `Cache-Control: private, no-store` on every `/ucp/v1/*` route so CDNs never cache or leak a response across `Poppy-Session` principals.
3. **Database-level order guard:** Enforce `UNIQUE (tenant_id, checkout_session_id)` on your order table. If a licensed PSP webhook and an active server-to-PSP timeout poll confirm the same payment concurrently, the database constraint guarantees exactly one order record is committed.
