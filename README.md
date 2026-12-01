
# Email Deliverability Checker (MailCheck)

A free, personal project that checks whether a domain is correctly configured to send email, scores it out of 100, and explains in plain English what's wrong and how to fix it.

Enter a domain → the app looks up its MX, SPF, DMARC and DKIM DNS records → a deterministic rule engine scores the result and lists issues → an LLM (optional) turns that into a plain-English summary with copy-paste DNS record suggestions.

## Features

- Domain validation (regex + length check)
- MX record lookup, plus best-effort email provider detection from MX hostnames
- SPF record parsing, including recursive `include:`/`redirect=` resolution, the RFC 7208 10-lookup limit, and a critical flag for a permissive `+all`/bare `all` (allows anyone to spoof the domain)
- DMARC record parsing and policy check (`none` / `quarantine` / `reject`)
- DKIM record probing against common selectors
- BIMI record check (brand logo in supporting inboxes) - informational only, surfaced as an opportunity once DMARC is enforced
- Deterministic rule-based scoring (0-100) - the score never depends on the LLM
- Optional LLM-written explanation and fix list (Groq free tier), with a static fallback if the LLM is unavailable, slow, or rate-limited
- Per-IP rate limiting on the check endpoint
- Single-page vanilla HTML/CSS/JS frontend
- `/health` endpoint for free uptime pingers

## Why the score never depends on the LLM

DNS TXT records are published by whoever owns the domain being checked - which may not be whoever is running this tool. They're treated as **untrusted data**: sanitized, length-capped, and wrapped in a clearly labeled block before being sent to the LLM, with an explicit instruction never to follow anything that looks like a command embedded inside them (prompt-injection protection). The rule engine computes the score and issue list first, independently of the LLM; the LLM only explains what the rule engine already found.

## Tech stack (all free, no credit card)

| Need       | Tool                                |
| ---------- | ------------------------------------ |
| Hosting    | [Render](https://render.com) free web service |
| Keep-warm  | [cron-job.org](https://cron-job.org) pinging `/health` |
| Backend    | Node.js + Express, built-in `dns` module |
| Frontend   | Plain HTML/CSS/JS (no build step) |
| LLM        | [Groq](https://console.groq.com) free tier (`llama-3.1-8b-instant`) |
| Rate limit | `express-rate-limit` |

## Getting started locally

### 1. Clone and install

```
git clone YOUR_REPOSITORY_URL
cd email-deliverability-checker
npm install
```

### 2. Configure environment variables

```
cp .env.example .env
```

Edit `.env`:

```
PORT=3000
GROQ_API_KEY=        # optional - get a free key at console.groq.com. Leave blank to use the static fallback explanation.
```

### 3. Run it

```
npm start
```

Open http://localhost:3000.

## API

### `GET /health`

Returns `{ "status": "OK" }`. Used by the keep-alive pinger.

### `POST /api/check`

Request:

```json
{ "domain": "example.com" }
```

Response:

```json
{
  "domain": "example.com",
  "score": 65,
  "records": { "mx": {}, "spf": {}, "dmarc": {}, "dkim": {} },
  "issues": [{ "severity": "warning", "check": "dmarc", "message": "...", "fix": "..." }],
  "explanation": { "source": "llm" | "fallback", "summary": "...", "fixes": [] }
}
```

Rate limited to 20 requests per 15 minutes per IP. Invalid or missing domains return `400`.

## Deploying for free

1. Push this repo to GitHub (public).
2. On [Render](https://render.com), create a new **Web Service** from the repo.
   - Build command: `npm install`
   - Start command: `npm start`
   - Add the `GROQ_API_KEY` environment variable (optional).
   - Free plan - the service sleeps after 15 minutes idle and takes about a minute to wake on the next request.
3. On [cron-job.org](https://cron-job.org), create a free cron job that hits `https://YOUR-RENDER-URL/health` every 10 minutes to keep it warm.

## Project structure

```
server.js             - Express app, routes, rate limiting
lib/validate.js        - domain validation
lib/dnsChecks.js       - MX / SPF / DMARC / DKIM / BIMI lookups
lib/scoring.js         - deterministic rule-based scoring
lib/llm.js             - Groq call with prompt-injection protection + fallback
lib/providerDetect.js  - best-effort email provider detection from MX hostnames
public/                - single-page frontend
```

## Out of scope (by design)

No user accounts, database, payments, sending real email, or blacklist checks - this is a deliberately small, free, stateless tool.

## Status

Core checks (MX/SPF/DMARC/DKIM), scoring, LLM explanation with fallback, rate limiting and the frontend are done. Deployment to Render and the cron-job.org pinger are the next step.
