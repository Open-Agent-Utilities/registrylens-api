# registry-lens

Domain registration intelligence API: RDAP records, Wayback continuity, aged-domain scoring & batch ranking.

**Live instance:** https://global-transit-authority.org (free tier: POST `/keys/self-serve` with an email → bearer key, no card)

## Quick start
```bash
# free key
curl -X POST https://global-transit-authority.org/keys/self-serve -H 'Content-Type: application/json' -d '{"email":"you@example.com"}'

# MCP endpoint (streamable-HTTP JSON-RPC: initialize / tools/list / tools/call)
curl -X POST https://global-transit-authority.org/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Install an MCP client connection

[Setup for Codex, VS Code, and GitHub Copilot](docs/mcp-install.md).

Request a free product key using the Quick start command above. Set the environment variable `REGISTRY_LENS_MCP_API_KEY` to the returned `data.api_key` value.

For Claude Code, merge this entry into your project's `.mcp.json` and launch the client from that environment.

```json
{
  "mcpServers": {
    "registry-lens": {
      "type": "http",
      "url": "https://global-transit-authority.org/mcp",
      "headers": {
        "Authorization": "Bearer ${REGISTRY_LENS_MCP_API_KEY}"
      }
    }
  }
}
```

Other MCP clients can use the same URL with Streamable HTTP and the `Authorization: Bearer YOUR_API_KEY` header. Supply the key through your client's secret input when available. `initialize` and `tools/list` are public. Tool calls require a product key.

## Deployment shape
- FastAPI gateway (systemd user service) on the VPS, fronted by a Cloudflare Tunnel
- SQLite (WAL) for keys, metering, watches, invoices; Stripe (LIVE) subscriptions for paid tiers
- Port 8806; per-product data dir `/home/hermes/apps/registrylens/data/`
- Shared MCP transport: `gateway/../_shared/mcp_transport.py` (mirrored here)

## Operations
- `GET /health` — liveness
- `GET /.well-known/mcp-manifest.json` — tool discovery document
- `POST /mcp` — MCP streamable-HTTP transport (protocol 2025-03-26)
- `GET /docs` — OpenAPI docs; `GET /openapi.json` — raw schema

## Status
Live in production since 2026-11-30. All endpoints verified with real upstream data
(FRED, CoinGecko, DefiLlama, crt.sh, RDAP, Internet Archive, public RPCs).

Operated by Open Agents · contact: 6neonedge9@gmail.com

## Entity checks

`rl_vat_iban_check` / `POST /v1/entities/vat-iban` takes `vat`, `iban`
or both. Only VAT is submitted to the European Commission VIES service.
EU member state and XI prefixes are accepted. IBAN checks use Swift
IBAN Registry release 103. The server returns format and checksum evidence
without repeating or storing the submitted IBAN.

`rl_ofac_name_check` / `POST /v1/entities/ofac-sdn` searches one name against
the official Specially Designated Nationals (SDN) publication. It returns
primary-name and alias evidence from normalized names and reordered tokens.
All candidates require human review. A missing candidate on this list is
a distinct result from an unavailable publication.

## Compare website trust receipts

Call `rl_website_trust_compare` over MCP or `POST /v1/trust/compare`. Pass
two original `rl_website_trust` report data objects for the same domain as
`baseline` and `current`, with the newer report in `current`. Older
unversioned receipts are supported.

The response compares registration status and dated fields, archive sample
metadata, public DNS address counts and sampled HTTPS certificate evidence.
Uncertain checks include a reason. Missing optional fields remain unmeasured
while valid changes in the same finding still appear. The comparison uses the
supplied receipts without network requests or storage.
