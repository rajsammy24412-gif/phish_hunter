# Brand-Neutral Phishing Infrastructure Hunter

A defensive research utility that triages a supplied list of candidate domains using DNS resolution, HTTP response inspection, HTML title/body extraction, generic phishing-kit fingerprints, social-engineering lure indicators, parked-page filtering, and arbitrary-path response comparison.

**This project does not generate or guess domain names.** It analyses only domains explicitly supplied in `data/domains.txt` or another operator-provided input file. Use it only for domains you own, are authorized to assess, or are included in a feed whose terms permit this activity.

## Detection approach

1. **Candidate intake:** read and deduplicate domains from a text file.
2. **DNS context:** resolve A records and record public IP addresses; non-public destinations are rejected as a basic SSRF safeguard.
3. **HTTP inspection:** request the root page over HTTPS first, then HTTP if HTTPS fails. TLS verification remains enabled.
4. **Page parsing:** extract the HTML title and visible text.
5. **Technical fingerprinting:** look for generic implementation artifacts such as localization hooks, asset-directory conventions, and tracking-parameter patterns. These are configurable clues, not proof of a specific actor or kit.
6. **Lure analysis:** detect generic prize, account-pressure, and payment-data language.
7. **Routing comparison:** request one synthetic path and compare its response body with the root page. Identical content may indicate catch-all routing or a single-page application; it is not independently malicious.
8. **Noise reduction:** flag common parked/placeholder and access-challenge pages so they are not treated as strong phishing evidence without corroborating technical indicators.
9. **Evidence and deduplication:** output one result per input domain to CSV and JSONL for review.

## Install

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python src/phish_hunter.py --input data/domains.txt
```

Custom input/output paths:

```bash
python src/phish_hunter.py -i candidates.txt -o reports/run-01.csv --jsonl reports/run-01.jsonl --concurrency 5
```

Concurrency is deliberately capped at 10. Start with the default of 5 and respect the target's rate limits and applicable policies.

## Output fields

| Field | Meaning |
|---|---|
| `status` | `suspicious`, `review`, `no_strong_signal`, `unresolved`, `fetch_error`, or `skipped` |
| `ips` | Resolved public IP addresses |
| `title` | Extracted HTML title |
| `score` | Heuristic score from configured indicators |
| `confidence` | Triage confidence band, not a probability |
| `signals` | Exact reasons that contributed to the result |
| `final_url` | URL after redirects |

## Limitations

- Static HTML inspection can miss JavaScript-rendered content, image-only lures, and cloaked pages.
- A shared page template or identical response on an arbitrary path is not proof of phishing.
- Generic lure terms can occur on legitimate pages; corroborate multiple independent indicators.
- DNS and HTTP observations are time-sensitive snapshots.
- This version does not bypass bot protections, use residential proxies, disable TLS verification, submit forms, or interact with login/payment workflows.
- The score is a prioritization aid. An analyst must validate the evidence before making a maliciousness determination.

## Suggested research extensions

- Add passive DNS and certificate-transparency feed ingestion.
- Store first-seen/last-seen timestamps and compare changes across runs.
- Add screenshot capture in an isolated analysis environment.
- Add YARA-like configurable HTML/JavaScript signatures with test fixtures.
- Add unit tests for title extraction, parked-page filtering, and score calculation.

## Responsible use

For defensive research and authorized security testing only. Do not use this tool to access private systems, collect credentials, evade access controls, or conduct high-volume probing. Do not publish client data, secrets, API tokens, or unredacted victim indicators.
