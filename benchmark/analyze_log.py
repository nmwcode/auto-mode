#!/usr/bin/env python3
"""
Analyze ~/.claude/logs/auto_mode_timing.log
Reports per-tier latency stats and top slow commands.
Usage: python3 analyze_log.py [--last N]
"""

import re
import sys
from collections import defaultdict
from pathlib import Path

LOG = Path.home() / ".claude" / "logs" / "auto_mode_timing.log"
LINE_RE = re.compile(
    r"(\d+:\d+:\d+)\s+(\d+)ms\s+tool=(\S+)\s+tier=(\S+)\s+decision=(\S+)"
)


def percentile(data: list[int], p: float) -> int:
    if not data:
        return 0
    s = sorted(data)
    idx = int(len(s) * p / 100)
    return s[min(idx, len(s) - 1)]


def main():
    last_n = None
    if "--last" in sys.argv:
        idx = sys.argv.index("--last")
        if idx + 1 < len(sys.argv):
            last_n = int(sys.argv[idx + 1])

    if not LOG.exists():
        print(f"Log not found: {LOG}")
        sys.exit(1)

    lines = LOG.read_text().splitlines()
    if last_n:
        lines = lines[-last_n:]

    by_tier: dict[str, list[int]] = defaultdict(list)
    by_tool: dict[str, list[int]] = defaultdict(list)
    tier_decisions: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    total = 0

    for line in lines:
        m = LINE_RE.search(line)
        if not m:
            continue
        _time, ms, tool, tier, decision = m.groups()
        ms = int(ms)
        by_tier[tier].append(ms)
        by_tool[tool].append(ms)
        tier_decisions[tier][decision] += 1
        total += 1

    if not total:
        print("No entries parsed.")
        sys.exit(1)

    print(f"\nauto_mode timing log — {total} entries", end="")
    if last_n:
        print(f" (last {last_n})", end="")
    print(f"\nSource: {LOG}\n")

    print("── By tier ─────────────────────────────────────────────────────────────")
    print(f"{'Tier':<12} {'Count':>6} {'%':>5}  {'mean':>6} {'p50':>6} {'p95':>6} {'max':>6}  Decisions")
    for tier in sorted(by_tier, key=lambda t: -len(by_tier[t])):
        times = by_tier[tier]
        pct = 100 * len(times) / total
        decisions = ", ".join(f"{d}={n}" for d, n in sorted(tier_decisions[tier].items()))
        print(
            f"{tier:<12} {len(times):>6} {pct:>5.1f}%"
            f"  {sum(times)//len(times):>5}ms {percentile(times,50):>5}ms"
            f" {percentile(times,95):>5}ms {max(times):>5}ms  [{decisions}]"
        )

    print("\n── Top 10 tools by call count ───────────────────────────────────────────")
    print(f"{'Tool':<22} {'Count':>6}  {'mean':>6} {'p50':>6} {'p95':>6}")
    for tool, times in sorted(by_tool.items(), key=lambda x: -len(x[1]))[:10]:
        print(
            f"{tool:<22} {len(times):>6}"
            f"  {sum(times)//len(times):>5}ms {percentile(times,50):>5}ms"
            f" {percentile(times,95):>5}ms"
        )

    tier4 = by_tier.get("4", [])
    if tier4:
        print(f"\n── Tier 4 (API) detail ──────────────────────────────────────────────────")
        print(f"  {len(tier4)} API calls, avg {sum(tier4)//len(tier4)}ms, "
              f"p50 {percentile(tier4,50)}ms, p95 {percentile(tier4,95)}ms, "
              f"max {max(tier4)}ms")
        decisions = tier_decisions["4"]
        allow = decisions.get("allow", 0)
        deny = decisions.get("deny", 0)
        if allow + deny > 0:
            print(f"  allow={allow} deny={deny} deny_rate={100*deny/(allow+deny):.1f}%")


if __name__ == "__main__":
    main()
