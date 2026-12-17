# WooCommerce UCP (2026-08-25) and PAP 1.0 Adapter Reference

This directory illustrates how to mount an isolated UCP `2026-08-25` + PAP `1.0` protocol gateway over an existing WordPress / WooCommerce storefront while keeping WooCommerce as the single system of record for products, inventory, and orders.

Full integration overview: [Frontvia WooCommerce UCP Integration](https://frontvia.com/integrations/woocommerce/)

## Architecture Principle: Single System of Record Without PHP-FPM Overload

Running high-frequency autonomous agent searches directly inside WordPress PHP workers competes with human shoppers for PHP-FPM slots and MySQL connections. Instead, separate read indexing from order commits:

1. **Edge discovery routing:** Proxy `/.well-known/poppy.json`, `/.well-known/ucp`, and `/ucp/v1/*` at Nginx or Cloudflare without modifying WordPress themes.
2. **Incremental catalog cache:** Sync products and variations from WooCommerce REST v3 (`wc/v3/products` and `wc/v3/products/{id}/variations`) plus WooCommerce Webhooks (`product.updated`, `order.updated`) into the isolated gateway read layer.
3. **Live quote locking:** During `POST /ucp/v1/checkout-sessions`, compute shipping and tax against WooCommerce Shipping Zones and Tax Classes, verify current `sellable_qty`, and return an immutable `quote_snapshot` with `status: "requires_escalation"` and a signed `continue_url`.
4. **Hosted PSP settlement and idempotent writeback:** The buyer enters card details only on your licensed third-party PSP hosted checkout page (Stripe, Adyen, PayPal, or regional PSP; PCI-DSS `SAQ-A`). After verifying the PSP webhook signature and 5-tuple invariants (or confirming via active server-to-PSP polling), the gateway writes exactly one idempotent order to `POST /wp-json/wc/v3/orders`.
5. **Tracking readback and governed refunds:** `GET /ucp/v1/orders/{id}` (scoped to buyer `orders:read`) returns carrier tracking from WooCommerce order metadata, while refund or cancellation requests enter the three-step merchant workbench (`immutable preview -> explicit merchant confirmation -> idempotent execution`).

## Endpoint Mapping Summary

| Commerce Stage | WooCommerce Source | Exposed UCP / PAP 1.0 Contract |
| :--- | :--- | :--- |
| Domain discovery | Edge proxy (Nginx / Cloudflare) | `GET /.well-known/poppy.json`, `GET /.well-known/ucp` |
| Multi-SKU lookup | `GET /wp-json/wc/v3/products` + `/variations` | `POST /ucp/v1/catalog/search` |
| Quote lock | Shipping Zones + Tax Classes + stock check | `POST /ucp/v1/checkout-sessions` |
| Order commit | `POST /wp-json/wc/v3/orders` (post-PSP verification) | UCP `requires_escalation` + `Idempotency-Key` |
| Order tracking | `GET /wp-json/wc/v3/orders/{id}` + shipment meta | `GET /ucp/v1/orders/{id}` (`orders:read`) |

## Mapping Example

See [mapping-example.json](./mapping-example.json) for a concrete field-level mapping of:

- Variable product and variation SKU normalization
- Sellable stock calculation (`sellable_qty = max(0, stock_quantity - safety_buffer - active_soft_holds)`)
- Idempotent WooCommerce order writeback with UCP checkout session metadata
- Webhook triggers that keep the gateway catalog index synchronized

## Validate Your Discovery Files

Before routing traffic on your store domain, validate your `/.well-known/ucp` and `/.well-known/poppy.json` files locally with `npm run validate` or in the browser with the [Frontvia AI Commerce Checker](https://frontvia.com/tools/ai-commerce-checker/).
