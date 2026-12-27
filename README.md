# ResumeShield — ATS/Resume Hidden-Text & Prompt-Injection Scanner

**ResumeShield** is a zero-dependency Cloudflare Worker API and public web scanner that detects hidden white text, zero-width/bidi Unicode smuggling, invisible Unicode Tag payloads (`U+E0000..U+E007F`), PDF `1 1 1 rg` / `3 Tr` hidden text, and LLM prompt-injection attacks in resumes.

## Endpoints
- `GET /health` — liveness & rule count
- `GET /openapi.json` — OpenAPI 3.1.0 specification
- `POST /scan` (alias: `POST /v1/scan`) — scan `text`, `html`, and/or `pdf_base64` (strict 100 KiB cap, `413` if exceeded, `400` on invalid JSON/input, zero `500`s)

## Quick Test
```bash
node --test test/worker.test.mjs
```
