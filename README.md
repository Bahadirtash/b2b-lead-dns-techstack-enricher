# 🦀 B2B Domain Email, Social, Tech-Stack & SPF/DMARC Lead Enricher (`100% Rust`)

<!-- BAHATECH-MULTI-CHANNEL-START -->
## Enterprise Offline License, Cloud API & AI Agent Endpoint

- **Full Offline Lifetime License (`$0/mo`, zero cloud upload):** [ShieldMSP Radar — White-Label Domain Attack-Surface & SPF/DMARC Studio — $199](https://omni.bahatechsoftware.com/msp-attack-surface-kvkk-radar.html)  
  *Need all 14 compliance & cybersecurity suites + Chrome MV3 Extensions?* [Omni All-14 Master Pass — $499](https://omni.bahatechsoftware.com/#bundle)
- **Hosted Cloud API (Pay-Per-Event, zero setup):** [Apify Store — `bahatech/b2b-lead-dns-techstack-enricher`](https://apify.com/bahatech/b2b-lead-dns-techstack-enricher)
- **AI Agent Pay-Per-Call (`x402` v2 Base Mainnet USDC, PayAI Bazaar indexed):** [`https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app`](https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app)

<!-- BAHATECH-MULTI-CHANNEL-END -->

[![Bahadirtash/b2b-lead-dns-techstack-enricher MCP server](https://glama.ai/mcp/servers/Bahadirtash/b2b-lead-dns-techstack-enricher/badges/score.svg)](https://glama.ai/mcp/servers/Bahadirtash/b2b-lead-dns-techstack-enricher)

Ultra-fast, zero-browser **100% Pure Rust** B2B company domain enrichment engine and **Standby MCP Server (`/mcp`)** built for **Clay, Apollo, n8n, Make.com, Zapier, HubSpot, and AI SDR Agents**.

## What This Actor Extracts Per Company Domain
- **Verified Business Emails:** Extracts and deduplicates real corporate contact mailboxes while filtering image/asset false positives.
- **Corporate Social Profiles:** Automatically discovers official **LinkedIn, Instagram, X/Twitter, GitHub, and YouTube** company URLs.
- **14+ B2B Tech-Stack Signatures:** Detects Shopify, WooCommerce, WordPress, HubSpot, Intercom, Stripe, Cloudflare, Next.js, Google Tag Manager, Meta Pixel, Crisp, Zendesk, Klaviyo, and Webflow.
- **Live Email Deliverability & Anti-Spoofing Score (`0–100`):** Queries live `MX`, `SPF`, and `DMARC` DNS records so cold outreach teams never burn sender reputation on dead or unconfigured domains.
- **Dual Mode:** Works as a batch Apify Actor **and** an instant HTTP Standby **Model Context Protocol (`POST /mcp`)** tool (`enrich_b2b_domains`) for Claude, Cursor, OpenAI Agents, and n8n MCP nodes.

## Example Input JSON
```json
{
  "domains": [
    "shopify.com",
    "apify.com",
    "bahatechsoftware.com"
  ]
}
```

## Example Output Dataset Item
```json
{
  "domain": "bahatechsoftware.com",
  "httpStatus": 200,
  "title": "BahaTech Software",
  "emails": ["admin@bahatechsoftware.com"],
  "socials": ["https://github.com/Bahadirtash"],
  "techStack": ["Cloudflare"],
  "mxConfigured": true,
  "spfConfigured": true,
  "dmarcConfigured": true,
  "leadScore": 95,
  "sha256Evidence": "8f4c..."
}
```

## Enterprise Desktop & Unlimited API Suite
Need unlimited offline enrichment + 14 enterprise compliance & security engines? Visit **[BahaTech OmniServices Enterprise Studio](https://omni.bahatechsoftware.com/)**.

---

## Inspect & Test Online (Glama MCP Directory)

Inspect exported MCP tool schemas on [Glama MCP Servers](https://glama.ai/mcp/servers/Bahadirtash/b2b-lead-dns-techstack-enricher) or test JSON-RPC calls with [MCP Inspector](https://glama.ai/mcp/inspector).

<!-- BAHATECH-ECOSYSTEM-START -->

## Official Packages, Extensions & Pro License

- **crates.io (100% Pure Rust CLI):** `cargo install b2b-lead-dns-techstack-enricher` — [https://crates.io/crates/b2b-lead-dns-techstack-enricher](https://crates.io/crates/b2b-lead-dns-techstack-enricher)
- **Glama.ai MCP Directory:** [https://glama.ai/mcp/servers/@Bahadirtash/b2b-lead-dns-techstack-enricher](https://glama.ai/mcp/servers/@Bahadirtash/b2b-lead-dns-techstack-enricher)
- **Mozilla Firefox Add-on:** [https://addons.mozilla.org/en-US/firefox/addon/shieldmsp-live-spfdmarc-radar/](https://addons.mozilla.org/en-US/firefox/addon/shieldmsp-live-spfdmarc-radar/)
- **Open VSX (Cursor / Windsurf / VSCodium, Verified):** [https://open-vsx.org/namespace/bahatech](https://open-vsx.org/namespace/bahatech)
- **24/7 x402 v2 / MonetizedMCP Endpoint (Base USDC):** `https://bahatech-revenue-engine-5imrbgsjoq-ew.a.run.app/mcp`
- **Interactive Compliance Guide:** [https://omni.bahatechsoftware.com/guides/bulk-b2b-email-mx-dmarc-deliverability-guide.html](https://omni.bahatechsoftware.com/guides/bulk-b2b-email-mx-dmarc-deliverability-guide.html)
- **Instant Pro / Master Pass License (Polar.sh — Card / Apple Pay / Google Pay):** [Buy via Polar.sh](https://buy.polar.sh/polar_cl_c31oqV7mkGvLVGdrNDGdKRzjI3rPf2FE3MHw14KlAVG) • [All 15 Suites Storefront](https://omni.bahatechsoftware.com)

<!-- BAHATECH-ECOSYSTEM-END -->
