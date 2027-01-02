#!/usr/bin/env python3
"""Reproducible benchmark for cra-sla-vault SHA-256 chain & CycloneDX-to-KEV matching.

Uses only the Python standard library and deterministic synthetic fixtures sized to
reflect realistic CycloneDX 1.6 SBOMs and full CISA KEV catalog scale (~1,200 CVEs).
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import random
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from cra_sla_vault.sbom_kev_matcher import match_cyclonedx_against_kev, parse_cisa_kev_feed
from cra_sla_vault.sla_clock import SlaAuditChain


def _percentile(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return ordered[idx]


def _build_synthetic_sbom(component_count: int, seed: int) -> dict[str, object]:
    rng = random.Random(seed)
    ecosystems = ("deb/debian", "pypi", "npm", "cargo", "generic")
    components: list[dict[str, object]] = []
    for i in range(component_count):
        eco = ecosystems[i % len(ecosystems)]
        name = f"pkg-{i:04d}"
        version = f"{rng.randint(1, 5)}.{rng.randint(0, 12)}.{rng.randint(0, 20)}"
        components.append(
            {
                "bom-ref": f"comp-{i:04d}",
                "name": name,
                "version": version,
                "purl": f"pkg:{eco}/{name}@{version}",
                "cpe": f"cpe:2.3:a:vendor{i % 40}:{name}:{version}:*:*:*:*:*:*:*",
                "supplier": {"name": f"Vendor{i % 40}"},
            }
        )
    # Seed 3 deterministic matches against the synthetic KEV feed.
    if component_count >= 3:
        components[0] = {
            "bom-ref": "comp-seed-xz",
            "name": "xz-utils",
            "version": "5.6.0",
            "purl": "pkg:deb/debian/xz-utils@5.6.0?arch=amd64",
        }
        components[1] = {
            "bom-ref": "comp-seed-openssl",
            "name": "openssl",
            "version": "3.0.7",
            "purl": "pkg:generic/openssl@3.0.7",
            "cpe": "cpe:2.3:a:openssl:openssl:3.0.7:*:*:*:*:*:*:*",
            "supplier": {"name": "OpenSSL"},
        }
        components[2] = {
            "bom-ref": "comp-seed-curl",
            "name": "curl",
            "version": "8.4.0",
            "purl": "pkg:generic/curl@8.4.0",
        }
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {
                "bom-ref": "root-product",
                "name": "edge-gateway",
                "version": "2.4.1",
                "purl": "pkg:generic/edge-gateway@2.4.1",
            }
        },
        "components": components,
    }


def _build_synthetic_kev(kev_count: int) -> dict[str, object]:
    vulns: list[dict[str, object]] = [
        {
            "cveID": "CVE-2024-3094",
            "vendorProject": "Tukaani",
            "product": "XZ Utils",
            "vulnerabilityName": "XZ Utils Embedded Backdoor",
            "dateAdded": "2024-03-29",
            "dueDate": "2024-04-19",
            "knownRansomwareCampaignUse": "Unknown",
            "affectedPurls": ["pkg:deb/debian/xz-utils@5.6.0"],
        },
        {
            "cveID": "CVE-2023-0286",
            "vendorProject": "OpenSSL",
            "product": "openssl",
            "vulnerabilityName": "OpenSSL X.400 Type Confusion",
            "dateAdded": "2023-02-07",
            "dueDate": "2023-02-28",
            "knownRansomwareCampaignUse": "Known",
            "affectedVersions": ["3.0.7"],
        },
        {
            "cveID": "CVE-2023-38545",
            "vendorProject": "haxx",
            "product": "curl",
            "vulnerabilityName": "curl SOCKS5 Heap Buffer Overflow",
            "dateAdded": "2023-10-12",
            "dueDate": "2023-11-02",
            "knownRansomwareCampaignUse": "Unknown",
            "affectedPurls": ["pkg:generic/curl@8.4.0"],
        },
    ]
    for i in range(max(0, kev_count - len(vulns))):
        vulns.append(
            {
                "cveID": f"CVE-2025-{10000 + i}",
                "vendorProject": f"OtherVendor{i % 100}",
                "product": f"unrelated-lib-{i:04d}",
                "vulnerabilityName": f"Synthetic advisory {i}",
                "dateAdded": "2025-01-15",
                "dueDate": "2025-02-05",
                "knownRansomwareCampaignUse": "Unknown",
                "affectedPurls": [f"pkg:generic/unrelated-lib-{i:04d}@1.0.0"],
            }
        )
    return {"catalogVersion": "synthetic-bench-v1", "vulnerabilities": vulns}


def _bench_sla_chain(events: int, iterations: int, warmup: int) -> dict[str, object]:
    append_ms: list[float] = []
    verify_ms: list[float] = []
    tip_hash = ""
    for run_idx in range(warmup + iterations):
        chain = SlaAuditChain(f"CRA-BENCH-{run_idx:03d}")
        t0 = time.perf_counter()
        for seq in range(events):
            chain.append(
                event_type="STATUS_CHECK",
                timestamp_utc=f"2027-01-01T{(seq // 60) % 24:02d}:{seq % 60:02d}:00Z",
                actor="psirt@example.com",
                payload={"seq": seq, "stage": "early_warning", "csirt": "DE"},
            )
        t1 = time.perf_counter()
        ok, _ = chain.verify_chain()
        t2 = time.perf_counter()
        assert ok is True
        tip_hash = chain.tip_hash
        if run_idx >= warmup:
            append_ms.append((t1 - t0) * 1000.0)
            verify_ms.append((t2 - t1) * 1000.0)

    append_p50 = _percentile(append_ms, 50)
    verify_p50 = _percentile(verify_ms, 50)
    return {
        "events_per_chain": events,
        "iterations": iterations,
        "append_total_p50_ms": round(append_p50, 3),
        "append_total_p95_ms": round(_percentile(append_ms, 95), 3),
        "append_per_event_p50_us": round((append_p50 * 1000.0) / events, 2),
        "append_events_per_sec_p50": round(events / (append_p50 / 1000.0), 1) if append_p50 > 0 else 0.0,
        "verify_total_p50_ms": round(verify_p50, 3),
        "verify_total_p95_ms": round(_percentile(verify_ms, 95), 3),
        "verify_events_per_sec_p50": round(events / (verify_p50 / 1000.0), 1) if verify_p50 > 0 else 0.0,
        "sample_tip_prefix": tip_hash[:16],
    }


def _bench_sbom_kev(components: int, kev_entries_count: int, iterations: int, warmup: int) -> dict[str, object]:
    sbom = _build_synthetic_sbom(components, seed=20270102)
    kev_raw = _build_synthetic_kev(kev_entries_count)
    parse_ms: list[float] = []
    match_ms: list[float] = []
    match_count = 0

    for run_idx in range(warmup + iterations):
        t0 = time.perf_counter()
        entries = parse_cisa_kev_feed(kev_raw)
        t1 = time.perf_counter()
        matches = match_cyclonedx_against_kev(sbom, entries)
        t2 = time.perf_counter()
        match_count = len(matches)
        assert match_count == 3, f"expected 3 deterministic matches, got {match_count}"
        if run_idx >= warmup:
            parse_ms.append((t1 - t0) * 1000.0)
            match_ms.append((t2 - t1) * 1000.0)

    return {
        "components": components,
        "kev_entries": kev_entries_count,
        "iterations": iterations,
        "matches_found": match_count,
        "kev_parse_p50_ms": round(_percentile(parse_ms, 50), 3),
        "kev_parse_p95_ms": round(_percentile(parse_ms, 95), 3),
        "match_p50_ms": round(_percentile(match_ms, 50), 3),
        "match_p95_ms": round(_percentile(match_ms, 95), 3),
        "match_mean_ms": round(statistics.mean(match_ms), 3),
        "match_min_ms": round(min(match_ms), 3),
        "match_max_ms": round(max(match_ms), 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark cra-sla-vault SHA-256 chain and CycloneDX-KEV matching.")
    parser.add_argument("--events", type=int, default=1000, help="Events per SHA-256 audit chain (default: 1000)")
    parser.add_argument("--chain-iters", type=int, default=15, help="Measured SHA-256 chain iterations (default: 15)")
    parser.add_argument("--components", type=int, default=200, help="Synthetic CycloneDX component count (default: 200)")
    parser.add_argument("--kev-entries", type=int, default=1200, help="Synthetic CISA KEV catalog size (default: 1200)")
    parser.add_argument("--match-iters", type=int, default=7, help="Measured SBOM-KEV iterations (default: 7)")
    parser.add_argument("--warmup", type=int, default=2, help="Warmup iterations excluded from stats (default: 2)")
    parser.add_argument("--quick", action="store_true", help="Run compact CI smoke profile")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.quick:
        events, chain_iters, components, kev_entries, match_iters, warmup = 200, 5, 100, 300, 5, 1
    else:
        events = args.events
        chain_iters = args.chain_iters
        components = args.components
        kev_entries = args.kev_entries
        match_iters = args.match_iters
        warmup = args.warmup

    report = {
        "benchmark": "cra-sla-vault",
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "sla_chain": _bench_sla_chain(events=events, iterations=chain_iters, warmup=warmup),
        "cyclonedx_kev_match": _bench_sbom_kev(
            components=components,
            kev_entries_count=kev_entries,
            iterations=match_iters,
            warmup=warmup,
        ),
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sc = report["sla_chain"]
        mk = report["cyclonedx_kev_match"]
        print(f"cra-sla-vault benchmark | Python {report['python']} | {report['platform']}")
        print(
            f"SHA-256 chain ({sc['events_per_chain']} events x {sc['iterations']} runs): "
            f"append p50={sc['append_total_p50_ms']} ms p95={sc['append_total_p95_ms']} ms "
            f"({sc['append_per_event_p50_us']} us/event, {sc['append_events_per_sec_p50']} ev/s) | "
            f"verify p50={sc['verify_total_p50_ms']} ms p95={sc['verify_total_p95_ms']} ms "
            f"({sc['verify_events_per_sec_p50']} ev/s)"
        )
        print(
            f"CycloneDX-to-KEV ({mk['components']} comps x {mk['kev_entries']} CVEs x {mk['iterations']} runs, "
            f"hits={mk['matches_found']}): "
            f"parse p50={mk['kev_parse_p50_ms']} ms p95={mk['kev_parse_p95_ms']} ms | "
            f"match p50={mk['match_p50_ms']} ms p95={mk['match_p95_ms']} ms "
            f"(mean={mk['match_mean_ms']} ms)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
