import type { MedusaRequest, MedusaResponse } from "@medusajs/framework/http"

export const UCP_SPEC_VERSION = "2026-08-25"
export const PAP_PROTOCOL_VERSION = "1.0"

export interface WellKnownConfig {
  organizationName: string
  merchantDomain: string
  ucpRestEndpoint: string
}

function normalizeHostname(raw: string): string {
  const cleaned = raw.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "")
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(cleaned)) {
    throw new Error(`Invalid MERCHANT_PUBLIC_DOMAIN: "${raw}"`)
  }
  return cleaned
}

function normalizeHttpsEndpoint(raw: string): string {
  const parsed = new URL(raw.trim())
  if (parsed.protocol !== "https:" || parsed.search || parsed.hash) {
    throw new Error(`UCP_REST_ENDPOINT must be a clean https:// URL: "${raw}"`)
  }
  return raw.trim().replace(/\/+$/, "")
}

export function loadWellKnownConfig(env: NodeJS.ProcessEnv = process.env): WellKnownConfig {
  const organizationName = (env.MERCHANT_ORG_NAME || "Aster Studio").trim()
  const merchantDomain = normalizeHostname(env.MERCHANT_PUBLIC_DOMAIN || "merchant.example.com")
  const ucpRestEndpoint = normalizeHttpsEndpoint(
    env.UCP_REST_ENDPOINT || `https://${merchantDomain}/ucp/v1`
  )
  return { organizationName, merchantDomain, ucpRestEndpoint }
}

/**
 * Builds a PAP 1.0 compliant /.well-known/poppy.json payload.
 */
export function buildPoppyManifest(config: WellKnownConfig) {
  return {
    protocol_version: PAP_PROTOCOL_VERSION,
    organization: {
      name: config.organizationName,
      domain: config.merchantDomain,
    },
    auth: {
      scopes: {
        "orders:read": "Read my order status",
      },
    },
    extensions: {
      ucp: [
        {
          version: "1",
        },
      ],
    },
  }
}

/**
 * Builds a UCP 2026-08-25 Shopping REST compliant /.well-known/ucp payload.
 * Leaving payment_handlers empty ({}) enforces PCI-isolated hosted PSP checkout
 * via UCP requires_escalation so card PAN and CVC never enter LLM context.
 */
export function buildUcpManifest(config: WellKnownConfig) {
  return {
    ucp: {
      version: UCP_SPEC_VERSION,
      services: {
        "dev.ucp.shopping": [
          {
            version: UCP_SPEC_VERSION,
            transport: "rest",
            endpoint: config.ucpRestEndpoint,
            spec: `https://ucp.dev/${UCP_SPEC_VERSION}/specification/overview`,
            schema: `https://ucp.dev/${UCP_SPEC_VERSION}/services/shopping/rest.openapi.json`,
          },
        ],
      },
      capabilities: {
        "dev.ucp.shopping.catalog.search": [
          {
            version: UCP_SPEC_VERSION,
            spec: `https://ucp.dev/${UCP_SPEC_VERSION}/specification/shopping/catalog/search`,
            schema: `https://ucp.dev/${UCP_SPEC_VERSION}/schemas/shopping/catalog_search.json`,
          },
        ],
      },
      payment_handlers: {},
    },
  }
}

function setDiscoveryHeaders(res: MedusaResponse) {
  res.setHeader("Content-Type", "application/json; charset=utf-8")
  res.setHeader("Cache-Control", "public, max-age=300")
  res.setHeader("Access-Control-Allow-Origin", "*")
  res.setHeader("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
  res.setHeader("X-Content-Type-Options", "nosniff")
}

/**
 * Mount in src/api/.well-known/ucp/route.ts as:
 *   export { handleUcpManifest as GET } from "../../../lib/route-well-known"
 */
export async function handleUcpManifest(_req: MedusaRequest, res: MedusaResponse) {
  const config = loadWellKnownConfig()
  setDiscoveryHeaders(res)
  res.status(200).send(JSON.stringify(buildUcpManifest(config), null, 2))
}

/**
 * Mount in src/api/.well-known/poppy.json/route.ts as:
 *   export { handlePoppyManifest as GET } from "../../../lib/route-well-known"
 */
export async function handlePoppyManifest(_req: MedusaRequest, res: MedusaResponse) {
  const config = loadWellKnownConfig()
  setDiscoveryHeaders(res)
  res.status(200).send(JSON.stringify(buildPoppyManifest(config), null, 2))
}

/**
 * Optional single-route dispatcher if mounted behind a reverse proxy rewrite.
 */
export async function GET(req: MedusaRequest, res: MedusaResponse) {
  if (req.path.endsWith("/poppy.json")) {
    return handlePoppyManifest(req, res)
  }
  return handleUcpManifest(req, res)
}
