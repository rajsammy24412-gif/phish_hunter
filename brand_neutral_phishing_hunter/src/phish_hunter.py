#!/usr/bin/env python3
"""Brand-neutral phishing infrastructure triage for an authorized domain list.

This tool does NOT generate or guess domains. It examines only domains supplied
by the operator, performs low-concurrency DNS/HTTP checks, extracts page signals,
and writes a CSV/JSONL evidence log. A signal is a triage lead, not a verdict.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import html
import ipaddress
import json
import re
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import aiohttp

MAX_BODY = 150_000
USER_AGENT = "BrandNeutralPhishingResearch/1.0 (+defensive research)"

# Generic technical indicators adapted from the supplied sample. These are
# fingerprints, not proof of maliciousness; keep them easy to review and tune.
KIT_PATTERNS = {
    "asset_directory_marker": re.compile(r"/metaconfig/images/", re.I),
    "country_localization_marker": re.compile(r"__countryReady", re.I),
    "country_storage_marker": re.compile(r"localStorage\s*\.\s*getItem\s*\(\s*['\"]country['\"]", re.I),
    "tracking_parameter_pattern": re.compile(r"[?&]s=wa&t=\d{10}", re.I),
}
LURE_PATTERNS = {
    "prize_or_giveaway": re.compile(r"\b(anniversary|congratulations?|you\s+won|lucky\s+draw|free\s+gift|claim\s+your\s+(prize|gift|reward|bonus)|spin\s+the\s+wheel|redeem\s+now)\b", re.I),
    "account_pressure": re.compile(r"\b(verify\s+your\s+account|account\s+(will\s+be\s+)?suspended?|urgent\s+verification)\b", re.I),
    "payment_data_request": re.compile(r"\b(OTP|CVV|card\s+number|credit\s+card|bank\s+account)\b", re.I),
}
PARKED_PATTERNS = [
    re.compile(p, re.I) for p in (
        r"this domain (name )?is (for sale|available|parked)",
        r"buy this domain", r"domain parked", r"make an offer.{0,40}domain",
        r"sedoparking\.com", r"parkingcrew\.net", r"afternic\.com",
        r"<title>\s*(welcome to )?nginx!?\s*</title>",
        r"apache2? .*default page", r"website coming soon",
        r"<title>\s*(index of /|iis windows|default web site page)",
    )
]
CHALLENGE_PATTERNS = [
    re.compile(p, re.I) for p in (
        r"just a moment", r"cf-browser-verification", r"__cf_chl",
        r"attention required\s*\|\s*cloudflare", r"verifying you are human",
        r"enable javascript and cookies to continue", r"access denied",
    )
]


def clean_domain(value: str) -> str:
    value = value.strip().lower()
    if not value or value.startswith("#"):
        return ""
    if "://" in value:
        parsed = urlparse(value)
        value = parsed.hostname or ""
    value = value.split("/", 1)[0].split(":", 1)[0].strip(".")
    if not value or len(value) > 253 or ".." in value:
        raise ValueError(f"invalid domain: {value!r}")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError(f"invalid domain: {value!r}")
    return value


def public_addresses(host: str) -> list[str]:
    """Resolve a host and reject non-public destinations (basic SSRF guard)."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    addresses = sorted({item[4][0] for item in records})
    for raw in addresses:
        ip = ipaddress.ip_address(raw)
        if not ip.is_global:
            raise ValueError(f"refusing non-public destination for {host}: {raw}")
    return addresses


def extract_title(markup: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", markup[:25000], re.I | re.S)
    if not match:
        return ""
    return html.unescape(re.sub(r"\s+", " ", match.group(1))).strip()[:180]


def visible_text(markup: str) -> str:
    text = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", markup)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


async def fetch(session: aiohttp.ClientSession, url: str, semaphore: asyncio.Semaphore) -> dict:
    async with semaphore:
        try:
            async with session.get(url, allow_redirects=True, ssl=True) as response:
                chunks, size = [], 0
                async for chunk in response.content.iter_chunked(16384):
                    remaining = MAX_BODY - size
                    if remaining <= 0:
                        break
                    chunk = chunk[:remaining]
                    chunks.append(chunk)
                    size += len(chunk)
                    if size >= MAX_BODY:
                        break
                body = b"".join(chunks).decode("utf-8", "replace")
                return {"ok": True, "status": response.status, "body": body,
                        "final_url": str(response.url), "error": ""}
        except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
            return {"ok": False, "status": 0, "body": "", "final_url": url,
                    "error": f"{type(exc).__name__}: {str(exc)[:160]}"}


async def inspect_domain(domain: str, session: aiohttp.ClientSession,
                         semaphore: asyncio.Semaphore) -> dict:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        ips = public_addresses(domain)
        if not ips:
            return {"timestamp": now, "domain": domain, "status": "unresolved",
                    "ips": "", "http_status": "", "title": "", "score": 0,
                    "confidence": "none", "signals": "DNS did not resolve", "final_url": ""}
        root = await fetch(session, f"https://{domain}/", semaphore)
        if not root["ok"]:
            root = await fetch(session, f"http://{domain}/", semaphore)
        if not root["ok"] or not root["body"]:
            return {"timestamp": now, "domain": domain, "status": "fetch_error",
                    "ips": ";".join(ips), "http_status": root["status"], "title": "",
                    "score": 0, "confidence": "none", "signals": root["error"],
                    "final_url": root["final_url"]}

        # Probe a harmless, clearly synthetic path to test whether the server
        # serves the same application shell for arbitrary paths (SPA/wildcard clue).
        probe = await fetch(session, f"{root['final_url'].rstrip('/')}/__research_probe_7f3a", semaphore)
        markup = root["body"]
        title = extract_title(markup)
        text = visible_text(markup)
        signals: list[str] = []
        score = 0

        for name, pattern in KIT_PATTERNS.items():
            if pattern.search(markup):
                signals.append(f"kit:{name}")
                score += 3
        for name, pattern in LURE_PATTERNS.items():
            if pattern.search(text):
                signals.append(f"lure:{name}")
                score += 2
        if probe["ok"] and probe["status"] == 200 and probe["body"] and hashlib.sha256(probe["body"].encode()).digest() == hashlib.sha256(markup.encode()).digest():
            signals.append("routing:root_and_unusual_path_return_identical_content")
            score += 2
        if any(p.search(markup) for p in CHALLENGE_PATTERNS):
            signals.append("access:bot_or_access_challenge")
        parked = any(p.search(markup) for p in PARKED_PATTERNS) or len(text) < 40
        if parked:
            signals.append("page:possibly_parked_or_placeholder")

        # A challenge or parked page is not scored as phishing without an
        # independent technical fingerprint. This reduces noisy classifications.
        if parked and not any(s.startswith("kit:") for s in signals):
            score = 0
        if any(s.startswith("access:") for s in signals) and not any(s.startswith("kit:") for s in signals):
            score = 0

        status = "suspicious" if score >= 4 else "review" if score >= 2 else "no_strong_signal"
        confidence = "high" if score >= 7 else "moderate" if score >= 4 else "low" if score >= 2 else "none"
        return {"timestamp": now, "domain": domain, "status": status,
                "ips": ";".join(ips), "http_status": root["status"], "title": title,
                "score": score, "confidence": confidence,
                "signals": "; ".join(signals) if signals else "no configured indicators matched",
                "final_url": root["final_url"]}
    except ValueError as exc:
        return {"timestamp": now, "domain": domain, "status": "skipped",
                "ips": "", "http_status": "", "title": "", "score": 0,
                "confidence": "none", "signals": str(exc), "final_url": ""}


async def run(args: argparse.Namespace) -> list[dict]:
    domains = []
    for line in Path(args.input).read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            try:
                domain = clean_domain(line)
                if domain not in domains:
                    domains.append(domain)
            except ValueError as exc:
                print(f"[skip] {exc}", file=sys.stderr)
    timeout = aiohttp.ClientTimeout(total=args.timeout, connect=min(args.timeout, 8))
    connector = aiohttp.TCPConnector(limit=args.concurrency, limit_per_host=2)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"}
    sem = asyncio.Semaphore(args.concurrency)
    async with aiohttp.ClientSession(timeout=timeout, connector=connector, headers=headers) as session:
        tasks = [inspect_domain(domain, session, sem) for domain in domains]
        results = await asyncio.gather(*tasks)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Brand-neutral phishing page triage for an authorized domain list")
    parser.add_argument("-i", "--input", default="data/domains.txt", help="one candidate domain per line")
    parser.add_argument("-o", "--output", default="reports/findings.csv", help="CSV output path")
    parser.add_argument("--jsonl", default="reports/findings.jsonl", help="JSONL evidence output path")
    parser.add_argument("--concurrency", type=int, default=5, help="parallel requests (1-10; default 5)")
    parser.add_argument("--timeout", type=float, default=12, help="per-request timeout in seconds")
    args = parser.parse_args()
    if not 1 <= args.concurrency <= 10:
        parser.error("--concurrency must be between 1 and 10")
    if args.timeout < 2 or args.timeout > 60:
        parser.error("--timeout must be between 2 and 60 seconds")

    results = asyncio.run(run(args))
    out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True)
    fields = ["timestamp", "domain", "status", "ips", "http_status", "title", "score", "confidence", "signals", "final_url"]
    with out.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields); writer.writeheader(); writer.writerows(results)
    jsonl = Path(args.jsonl); jsonl.parent.mkdir(parents=True, exist_ok=True)
    with jsonl.open("w", encoding="utf-8") as fh:
        for row in results:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    for row in results:
        print(f"[{row['status'].upper():16}] {row['domain']:<35} score={row['score']} {row['signals']}")
    print(f"\nAnalysed {len(results)} candidate(s). CSV: {out} | JSONL: {jsonl}")
    print("Triage output only: manually validate findings before labelling a site malicious.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
