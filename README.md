# UCP (2026-08-25) & PAP 1.0 Merchant Reference Examples

Reference `/.well-known/ucp` (Universal Commerce Protocol `2026-08-25`, Shopping REST) and `/.well-known/poppy.json` (Personal Agent Protocol `1.0`) merchant discovery manifests, a zero-dependency Node.js 22+ 16-rule validator CLI, and commerce adapter schemas maintained by [Frontvia Commerce](https://frontvia.com/).

## Architecture Overview

```text
+-------------------------------------------------------------------+
| Personal AI Agents (Meta Muse, Claude Duet, Gemini, OpenClaw...)  |
+---------------------------------+---------------------------------+
                                  |
        1. GET /.well-known/poppy.json (PAP 1.0 domain identity)
        2. GET /.well-known/ucp        (UCP 2026-08-25 REST profile)
        3. POST /ucp/v1/catalog/search | /carts | /checkout-sessions
           Headers: Poppy-Version, Poppy-Session, Poppy-Extensions,
                    UCP-Agent, Idempotency-Key
                                  v
+-------------------------------------------------------------------+
| Merchant Domain Edge (Nginx / Cloudflare)                         |
|   /.well-known/*  -> public JSON, max-age=300, CORS enabled       |
|   /ucp/v1/*       -> private, no-store (never cross-cache)        |
+---------------------------------+---------------------------------+
                                  v
+-------------------------------------------------------------------+
| Isolated Protocol Gateway / Store Adapter                         |
|   WooCommerce REST v3 | Medusa v2 Modules | Custom Store / ERP    |
+------------------+-----------------------------+------------------+
                   |                             |
                   | status: requires_escalation | Verified PSP 5-tuple
                   | + signed continue_url       | webhook + active poll
                   v                             v
+----------------------------------+  +-----------------------------+
| Licensed Third-Party PSP Hosted  |  | Single System of Record     |
| Checkout (PCI-DSS SAQ-A)         |  | (WooCommerce / Medusa / ERP)|
| Card PAN & CVC never enter LLMs  |  | + Merchant Workbench        |
+----------------------------------+  |   preview -> confirm -> run |
                                      +-----------------------------+
```

## Five Engineering Invariants

1. **Clear protocol split:** PAP `1.0` (`/.well-known/poppy.json`) establishes TLS domain ownership, buyer `Poppy-Session` isolation, and buyer-scoped `orders:read` OAuth. UCP `2026-08-25` (`/.well-known/ucp`) handles deterministic multi-SKU catalog search (`POST /ucp/v1/catalog/search`), carts, immutable quotes, and order readbacks.
2. **Immutable server-side quote locking:** `POST /ucp/v1/checkout-sessions` computes live tax and shipping on the server and returns a time-bounded `quote_snapshot` with `expires_at` synchronized to the PSP checkout session.
3. **PCI-isolated hosted PSP handoff:** Keeping `"payment_handlers": {}` enforces UCP `requires_escalation` with a signed `continue_url` to a licensed third-party PSP hosted page (PCI-DSS `SAQ-A`). Card numbers and CVC values never enter model context or the protocol gateway.
4. **Single source of truth for orders:** Orders commit into the merchant's existing ledger (WooCommerce, Medusa v2, or custom ERP) only after verifying the PSP webhook signature and 5-tuple payment invariants (or matching active server-to-PSP polling), guarded by `UNIQUE (tenant_id, checkout_session_id)`.
5. **Governed merchant writes:** Across Web, MCP, and Skill interfaces, internal merchant workbench writes (such as refund approvals or address edits) follow `immutable preview -> explicit merchant confirmation -> idempotent execution`.

## Quick Start

Requires Node.js 22 or newer. No `npm install` step is needed.

```bash
# Run both manifest validation (16/16 checks) and built-in self-tests
npm test

# Validate the reference manifests in well-known/
npm run validate

# Run the CLI directly against your own local files
node scripts/validate.mjs \
  --poppy well-known/poppy.json \
  --ucp well-known/ucp.json \
  --domain merchant.example.com

# Fetch and validate a live merchant domain over HTTPS
node scripts/validate.mjs --domain merchant.example.com

# Output JSON or Markdown reports (for CI annotations or PR comments)
node scripts/validate.mjs --poppy well-known/poppy.json --ucp well-known/ucp.json --domain merchant.example.com --format markdown
node scripts/validate.mjs --poppy well-known/poppy.json --ucp well-known/ucp.json --domain merchant.example.com --format json
```

## Deterministic 16-Rule Validator Coverage

`scripts/validate.mjs` implements the same 16 deterministic checks used in the browser-based [Frontvia AI Commerce Checker](https://frontvia.com/tools/ai-commerce-checker/):

| Group | Rules | What Is Checked |
| :--- | :--- | :--- |
| **PAP 1.0** | `P1` to `P7` | Valid JSON under 256 KB, exact `protocol_version: "1.0"`, clean `organization.name` and `organization.domain`, strict domain ownership match, `extensions.ucp` array with `{ "version": "1" }`, object-mapped `auth.scopes`, and public secret-leak scan. |
| **UCP 2026-08-25** | `U1` to `U7` (+ `P7-UCP`) | Valid top-level `ucp` object, valid ISO date `ucp.version` (`2026-08-25` recommended), `services["dev.ucp.shopping"]` with `transport: "rest"`, clean public `https://` endpoint without trailing slash, version-aligned REST `spec`/`schema` HTTPS URLs, object-array `capabilities` including `dev.ucp.shopping.catalog.search`, and `payment_handlers: {}` PCI boundary check. |
| **Cross-Protocol** | `X1` to `X2` | Host parity between `organization.domain` in `poppy.json` and the UCP REST endpoint, plus deterministic `POST <endpoint>/catalog/search` wire preview with required PAP and UCP headers. |

## Repository Layout

```text
.
├── .github/workflows/validate.yml             # CI workflow running `npm test` on Node 22
├── well-known/
│   ├── ucp.json                               # Reference /.well-known/ucp (UCP 2026-08-25)
│   └── poppy.json                             # Reference /.well-known/poppy.json (PAP 1.0)
├── schemas/
│   ├── ucp-checkout-quote-response.json       # Immutable quote snapshot + requires_escalation handoff
│   ├── ucp-idempotency-headers.md             # Idempotency-Key, SHA-256 body fingerprint, 409 Conflict
│   └── merchant-write-guardrail.json          # Workbench preview -> confirm -> idempotent execution model
├── adapters/
│   ├── woocommerce/
│   │   ├── README.md                          # WooCommerce REST v3 + Webhook single-ledger architecture
│   │   └── mapping-example.json               # SKU, variation, sellable_qty, and order writeback mapping
│   ├── medusa-v2/
│   │   ├── README.md                          # Medusa v2 Sales Channel, Region, and Workflow mapping
│   │   └── route-well-known.ts                # Reference Medusa v2 API route for /.well-known/*
│   └── custom-api/
│       └── nginx-well-known.conf              # Nginx Content-Type, CORS, and no-store edge config
└── scripts/
    └── validate.mjs                           # Zero-dependency 16-rule CLI validator and self-test suite
```

## Guides and Tools

- Browser validator (no installation, runs client-side): https://frontvia.com/tools/ai-commerce-checker/
- Universal Commerce Protocol (UCP) overview: https://frontvia.com/learn/what-is-ucp/
- Personal Agent Protocol (PAP 1.0) overview: https://frontvia.com/learn/what-is-pap/
- Complete `/.well-known/ucp` and `poppy.json` implementation guide: https://frontvia.com/blog/ucp-poppy-json-implementation-guide/
- WooCommerce UCP and PAP 1.0 integration guide: https://frontvia.com/integrations/woocommerce/
- Medusa v2 UCP and PAP 1.0 integration guide: https://frontvia.com/integrations/medusa/

## License

MIT. See [LICENSE](./LICENSE).
