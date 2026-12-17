# Medusa v2 UCP (2026-08-25) and PAP 1.0 Adapter Reference

Medusa v2 provides modular commerce primitives (Sales Channels, Regions, Tax Providers, Shipping Options, Carts, Inventory, Fulfillment, and Workflows) that map cleanly onto UCP `2026-08-25` and PAP `1.0` while keeping PostgreSQL and Medusa as the single order ledger.

Full integration overview: [Frontvia Medusa v2 UCP Integration](https://frontvia.com/integrations/medusa/)

## Primitive Mapping

| Commerce Stage | Medusa v2 Module / API | UCP / PAP 1.0 Contract |
| :--- | :--- | :--- |
| Catalog scoping | Dedicated `Sales Channel` (e.g. `agentic-ucp`) + Publishable API Key | Scopes SKUs exposed via `POST /ucp/v1/catalog/search` |
| Multi-currency quotes | `Regions`, `Tax Providers`, `Shipping Options` | Locks immutable `quote_snapshot` in `POST /ucp/v1/checkout-sessions` |
| Stock verification | `Inventory Module` (`stocked_quantity - reserved_quantity`) | Emits deterministic `sellable_qty` and short-TTL cart holds |
| Payment handoff | Existing Medusa `Payment Module` hosted PSP checkout + `completeCartWorkflow` | UCP `requires_escalation` (`payment_handlers: {}`), zero card PAN/CVC in LLM context |
| Tracking and returns | `Fulfillment Module` and `Order Module` (Admin API) | `GET /ucp/v1/orders/{id}` (`orders:read`) + workbench preview-confirm-execute |

## Exposing `/.well-known/ucp` and `/.well-known/poppy.json`

[route-well-known.ts](./route-well-known.ts) contains a typed Medusa v2 API route reference using `@medusajs/framework/http` (`MedusaRequest`, `MedusaResponse`).

To mount both endpoints in a Medusa v2 project:

1. Place the shared manifest builders in `src/lib/ucp-pap-manifests.ts` (or reuse directly from `route-well-known.ts`).
2. Create two thin route files under `src/api/` that export `GET`:
   - `src/api/.well-known/ucp/route.ts` -> calls `handleUcpManifest(req, res)`
   - `src/api/.well-known/poppy.json/route.ts` -> calls `handlePoppyManifest(req, res)`
3. Set the required environment variables:
   - `MERCHANT_ORG_NAME` (for example `Aster Studio`)
   - `MERCHANT_PUBLIC_DOMAIN` (clean lowercase public hostname, for example `merchant.example.com`)
   - `UCP_REST_ENDPOINT` (public HTTPS base URL without trailing slash, for example `https://merchant.example.com/ucp/v1`)
4. If your reverse proxy terminates public traffic on the storefront domain while Medusa runs on an API subdomain, proxy `/.well-known/ucp` and `/.well-known/poppy.json` at the edge so TLS host ownership matches `organization.domain` (see `../custom-api/nginx-well-known.conf`).

## Verification

Verify the served JSON endpoints against all 16 deterministic checks:

```bash
node ../../scripts/validate.mjs --domain merchant.example.com
```

Or run a zero-install browser check at [Frontvia AI Commerce Checker](https://frontvia.com/tools/ai-commerce-checker/).
