#!/usr/bin/env python3

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_date(s: str) -> dt.date:
    return dt.datetime.strptime(s, "%Y-%m-%d").date()

def to_utc_start(d: dt.date) -> dt.datetime:
    return dt.datetime(d.year, d.month, d.day, 0, 0, 0, 0, tzinfo=dt.timezone.utc)

def to_utc_end(d: dt.date) -> dt.datetime:
    return dt.datetime(d.year, d.month, d.day, 23, 59, 59, 999000, tzinfo=dt.timezone.utc)

def iso_z(ts: dt.datetime) -> str:
    ts = ts.astimezone(dt.timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(ts.microsecond/1000):03d}Z"

def chunks_120_days(start: dt.date, end: dt.date, max_days: int = 120) -> Iterable[Tuple[dt.date, dt.date]]:
    if end < start:
        raise ValueError("end must be >= start")
    cur = start
    while cur <= end:
        chunk_end = min(end, cur + dt.timedelta(days=max_days - 1))
        yield cur, chunk_end
        cur = chunk_end + dt.timedelta(days=1)


def open_jsonl_gz(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    return gzip.open(path, "at", encoding="utf-8")

def rotate_path(base_dir: Path, kind: str, label: str, shard: int) -> Path:
    return base_dir / kind / f"{kind}_{label}_shard{shard:05d}.jsonl.gz"



def pick_english_description(cve: Dict[str, Any]) -> Optional[str]:
    descs = cve.get("descriptions") or []
    for d in descs:
        if (d.get("lang") or "").lower() == "en" and d.get("value"):
            return str(d["value"]).strip()
    for d in descs:
        if d.get("value"):
            return str(d["value"]).strip()
    return None

def extract_cwes(cve: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for w in (cve.get("weaknesses") or []):
        for d in (w.get("description") or []):
            val = d.get("value")
            if isinstance(val, str) and val:
                out.append(val.strip())
    seen = set()
    deduped = []
    for x in out:
        if x not in seen:
            seen.add(x)
            deduped.append(x)
    return deduped

def extract_references(cve: Dict[str, Any], limit: int = 50) -> List[Dict[str, Any]]:
    out = []
    for r in (cve.get("references") or []):
        url = r.get("url")
        if not url:
            continue
        out.append({"url": url, "source": r.get("source"), "tags": r.get("tags") or []})
        if len(out) >= limit:
            break
    return out

def extract_metrics(cve: Dict[str, Any]) -> Dict[str, Any]:
    metrics = cve.get("metrics") or {}
    out: Dict[str, Any] = {}

    def best_block(key: str) -> Optional[Dict[str, Any]]:
        arr = metrics.get(key) or []
        if not arr:
            return None
        for item in arr:
            if (item.get("type") or "").lower() == "primary":
                return item
        return arr[0]

    for key, label in [
        ("cvssMetricV40", "cvss_v4"),
        ("cvssMetricV31", "cvss_v31"),
        ("cvssMetricV30", "cvss_v30"),
        ("cvssMetricV2",  "cvss_v2"),
    ]:
        block = best_block(key)
        if not block:
            continue
        cvss = block.get("cvssData") or {}
        out[label] = {
            "baseScore": cvss.get("baseScore"),
            "baseSeverity": cvss.get("baseSeverity"),
            "vectorString": cvss.get("vectorString"),
            "version": cvss.get("version"),
            "exploitabilityScore": block.get("exploitabilityScore"),
            "impactScore": block.get("impactScore"),
        }
    return out

def extract_affected_cpes(cve: Dict[str, Any], limit: int = 1000) -> List[Dict[str, Any]]:
    configs = cve.get("configurations") or []
    out: List[Dict[str, Any]] = []

    def walk(nodes: List[Dict[str, Any]]):
        nonlocal out
        for node in nodes:
            for cm in (node.get("cpeMatch") or []):
                out.append({
                    "criteria": cm.get("criteria"),
                    "matchCriteriaId": cm.get("matchCriteriaId"),
                    "vulnerable": cm.get("vulnerable"),
                    "versionStartIncluding": cm.get("versionStartIncluding"),
                    "versionStartExcluding": cm.get("versionStartExcluding"),
                    "versionEndIncluding": cm.get("versionEndIncluding"),
                    "versionEndExcluding": cm.get("versionEndExcluding"),
                })
                if len(out) >= limit:
                    return
            children = node.get("children") or []
            if children:
                walk(children)
            if len(out) >= limit:
                return

    for cfg in configs:
        walk(cfg.get("nodes") or [])
        if len(out) >= limit:
            break
    return out

def normalize_facts(vuln_item: Dict[str, Any]) -> Dict[str, Any]:
    cve = vuln_item.get("cve") or {}
    return {
        "cve_id": cve.get("id"),
        "sourceIdentifier": cve.get("sourceIdentifier"),
        "published": cve.get("published"),
        "lastModified": cve.get("lastModified"),
        "vulnStatus": cve.get("vulnStatus"),
        "description": pick_english_description(cve),
        "cwes": extract_cwes(cve),
        "metrics": extract_metrics(cve),
        "affected_cpes": extract_affected_cpes(cve),
        "references": extract_references(cve),
    }


def build_sft_example(facts: Dict[str, Any]) -> Dict[str, Any]:
    metrics = facts.get("metrics") or {}
    m = metrics.get("cvss_v4") or metrics.get("cvss_v31") or metrics.get("cvss_v30") or metrics.get("cvss_v2") or {}
    score = m.get("baseScore")
    sev = m.get("baseSeverity")
    vec = m.get("vectorString")

    refs = [r.get("url") for r in (facts.get("references") or []) if r.get("url")]
    refs = refs[:10]

    affected = facts.get("affected_cpes") or []
    affected_preview = affected[:30]

    prompt = (
        f"Explain {facts.get('cve_id')} for a security engineer.\n"
        f"Use only the provided record. Include: what it is, impact, affected products/versions, severity, and mitigations.\n"
        f"If mitigations or affected versions are not present, say so."
    )

    out_lines = []
    out_lines.append(f"{facts.get('cve_id')}: {facts.get('description') or 'No description provided.'}")
    out_lines.append("")
    out_lines.append("Severity:")
    out_lines.append(f"- Score: {score if score is not None else 'N/A'}")
    out_lines.append(f"- Severity: {sev or 'N/A'}")
    out_lines.append(f"- Vector: {vec or 'N/A'}")

    out_lines.append("")
    out_lines.append("Affected (preview):")
    if affected_preview:
        for a in affected_preview:
            crit = a.get("criteria") or a.get("matchCriteriaId") or "N/A"
            rng = []
            for k in ("versionStartIncluding","versionStartExcluding","versionEndIncluding","versionEndExcluding"):
                if a.get(k):
                    rng.append(f"{k}={a[k]}")
            rng_s = f" ({', '.join(rng)})" if rng else ""
            out_lines.append(f"- {crit} | vulnerable={a.get('vulnerable')}{rng_s}")
        if len(affected) > len(affected_preview):
            out_lines.append(f"- ... truncated ({len(affected)} total)")
    else:
        out_lines.append("- Not present in the record.")

    out_lines.append("")
    out_lines.append("Mitigations:")
    out_lines.append("- Not present in the record. Use vendor advisories/patch notes from the sources if available.")

    out_lines.append("")
    out_lines.append("Sources:")
    if refs:
        out_lines.extend([f"- {u}" for u in refs])
    else:
        out_lines.append("- Not present in the record.")

    return {"input": prompt, "output": "\n".join(out_lines).strip(), "meta": {"cve_id": facts.get("cve_id")}}


@dataclass
class NvdClient:
    api_key: str
    sleep_seconds: float
    timeout: int
    max_retries: int

    def headers(self) -> Dict[str, str]:
        return {
            "User-Agent": "nvd-cve-export/2.0",
            "apiKey": self.api_key,  # passed in header as documented :contentReference[oaicite:7]{index=7}
        }

    def get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        last_err = None
        for attempt in range(1, self.max_retries + 1):
            try:
                r = requests.get(BASE_URL, headers=self.headers(), params=params, timeout=self.timeout)
                if r.status_code == 200:
                    return r.json()

                if r.status_code in (429, 500, 502, 503, 504):
                    # backoff; also honor Retry-After if present
                    ra = r.headers.get("Retry-After")
                    backoff = float(ra) if ra else min(60.0, 2 ** (attempt - 1))
                    time.sleep(backoff)
                    continue

                raise RuntimeError(f"HTTP {r.status_code}: {r.text[:500]}")
            except Exception as e:
                last_err = e
                time.sleep(min(60.0, 2 ** (attempt - 1)))
        raise RuntimeError("Failed after retries") from last_err

def export_window(
    client: NvdClient,
    out_dir: Path,
    label: str,
    date_params: Dict[str, str],
    results_per_page: int,
    shard_size: int,
    write_sft: bool,
) -> Tuple[int, int]:
    """
    Fetch a 120-day window with startIndex pagination.
    Writes raw + facts (+ optional sft) JSONL.GZ
    """
    start_index = 0
    written = 0
    calls = 0
    shard = 0

    raw_f = open_jsonl_gz(rotate_path(out_dir, "raw", label, shard))
    facts_f = open_jsonl_gz(rotate_path(out_dir, "facts", label, shard))
    sft_f = open_jsonl_gz(rotate_path(out_dir, "sft", label, shard)) if write_sft else None

    try:
        while True:
            params = {**date_params, "startIndex": start_index, "resultsPerPage": results_per_page}
            data = client.get(params)
            calls += 1

            vulns = data.get("vulnerabilities") or []
            if not vulns:
                break

            for item in vulns:
                # raw
                raw_f.write(json.dumps(item, ensure_ascii=False) + "\n")

                # facts
                facts = normalize_facts(item)
                if facts.get("cve_id"):
                    facts_f.write(json.dumps(facts, ensure_ascii=False) + "\n")

                    # sft
                    if sft_f is not None:
                        sft_f.write(json.dumps(build_sft_example(facts), ensure_ascii=False) + "\n")

                written += 1

                # rotate shard files
                if written % shard_size == 0:
                    raw_f.close(); facts_f.close()
                    if sft_f is not None:
                        sft_f.close()
                    shard += 1
                    raw_f = open_jsonl_gz(rotate_path(out_dir, "raw", label, shard))
                    facts_f = open_jsonl_gz(rotate_path(out_dir, "facts", label, shard))
                    if write_sft:
                        sft_f = open_jsonl_gz(rotate_path(out_dir, "sft", label, shard))

            total = data.get("totalResults")
            rpp = int(data.get("resultsPerPage", results_per_page))
            start = int(data.get("startIndex", start_index))
            start_index = start + rpp

            if total is not None and start_index >= int(total):
                break

            # NVD workflow guidance: sleep between requests (example 6s) :contentReference[oaicite:8]{index=8}
            time.sleep(client.sleep_seconds)

    finally:
        raw_f.close(); facts_f.close()
        if sft_f is not None:
            sft_f.close()

    return written, calls


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api-key", default=os.getenv("NVD_API_KEY"), required=False,
                    help="NVD API key (or set NVD_API_KEY env var)")
    ap.add_argument("--out", default="out", help="Output directory (default out)")
    ap.add_argument("--mode", choices=["published", "lastmod"], default="published",
                    help="Backfill should use published; incremental should use lastmod")
    ap.add_argument("--start", required=True, help="Start date YYYY-MM-DD (inclusive)")
    ap.add_argument("--end", required=True, help="End date YYYY-MM-DD (inclusive)")
    ap.add_argument("--results-per-page", type=int, default=2000, help="NVD recommends/limits max 2000 per page")
    ap.add_argument("--sleep", type=float, default=2.0, help="Seconds between requests (default 2.0 with API key)")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--retries", type=int, default=8)
    ap.add_argument("--shard-size", type=int, default=50_000, help="Rotate output every N CVE items")
    ap.add_argument("--write-sft", action="store_true", help="Also write SFT instruction JSONL")

    args = ap.parse_args()
    if not args.api_key:
        raise SystemExit("Provide --api-key or set NVD_API_KEY.")

    start_d = parse_date(args.start)
    end_d = parse_date(args.end)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    client = NvdClient(
        api_key=args.api_key,
        sleep_seconds=args.sleep,
        timeout=args.timeout,
        max_retries=args.retries,
    )

    total_written = 0
    total_calls = 0

    # NVD date ranges limited to 120 consecutive days :contentReference[oaicite:9]{index=9}
    for w_start, w_end in chunks_120_days(start_d, end_d, max_days=120):
        start_dt = to_utc_start(w_start)
        end_dt = to_utc_end(w_end)

        if args.mode == "published":
            date_params = {"pubStartDate": iso_z(start_dt), "pubEndDate": iso_z(end_dt)}
            label = f"{w_start:%Y%m%d}_{w_end:%Y%m%d}_pub"
        else:
            date_params = {"lastModStartDate": iso_z(start_dt), "lastModEndDate": iso_z(end_dt)}
            label = f"{w_start:%Y%m%d}_{w_end:%Y%m%d}_lastmod"

        written, calls = export_window(
            client=client,
            out_dir=out_dir,
            label=label,
            date_params=date_params,
            results_per_page=args.results_per_page,
            shard_size=args.shard_size,
            write_sft=args.write_sft,
        )

        total_written += written
        total_calls += calls
        print(f"[{label}] wrote {written} items in {calls} calls")
        sys.stdout.flush()

    print(f"Done. Total items: {total_written}. Total API calls: {total_calls}")


if __name__ == "__main__":
    main()
