"""PROJECTION (no new tests): suitable volume limits after Items 1+3+4, based on measured data.
Assumptions stated; values are estimates, not measurements."""
# Measured anchors (this 12-CPU host, handler+JSON warm):
row_lat = {  # rows -> (metrics_ms, dashboard_ms)
    100000: (203, 99),
    200000: (497, 201),
    400000: (847, 384),
    1000000: (2122, 1124),
}
def interp_linear(rows):
    # ~O(N) model from anchors
    # slope from 400k vs 1M
    if rows <= 100000:
        return (95, 45)  # something just under the 100k value
    # linear fit from (100k,203)->(1M,2122)
    m_met = (2122 - 203) / (1000000 - 100000)
    m_dash = (1124 - 99) / (1000000 - 100000)
    b_met = 203 - m_met * 100000
    b_dash = 99 - m_dash * 100000
    return (b_met + m_met * rows, b_dash + m_dash * rows)

print("Baseline (no changes) — metrics/dashboard latency grows ~linearly with hot-table row count:")
for n in [50000, 100000, 250000, 500000, 1000000]:
    m, d = interp_linear(n)
    print(f"  {n:>9,} rows -> metrics ~{m:>5,.0f}ms | dashboard ~{d:>5,.0f}ms")

print()
print("="*78)
print("AFTER Items 1+3+4 — notation: 'hot rows' capped by retention; reads flat.")
print("="*78)
# Item1: retention caps hot table. Assume 1-day and 3-day hot windows at target rates.
for dev_per_hr in [2000]:  # per-device logs/hr
    for devices in [10, 100, 1000]:
        per_s = devices * dev_per_hr / 3600
        per_day = per_s * 86400
        hot1 = per_day          # 1-day hot window
        hot3 = per_day * 3      # 3-day hot window
        # Item4 cache: cached metrics/dashboard ~ near-zero on hits; cold slower.
        # Item3: removes the per-page COUNT(*) (affects event/hunt pages, not metrics/dashboard).
        print(f"  {devices:>4} dev x {dev_per_hr:,}/hr each: write ingest avg {per_s:,.0f} logs/s")
        m1, d1 = interp_linear(hot1)
        m3, d3 = interp_linear(hot3)
        print(f"       hot window 1d ={hot1:>10,.0f} rows -> metrics ~{m1:>5,.0f}ms (cached ~0) | dash ~{d1:>5,.0f}ms")
        print(f"       hot window 3d ={hot3:>10,.0f} rows -> metrics ~{m3:>5,.0f}ms (cached ~0) | dash ~{d3:>5,.0f}ms")

print()
print("Baseline write-side limits (unchanged by 1/3/4):")
print("  full-path ingest 347/s | raw bulk ~19.5k/s | concurrent burst ~1.7k/s")
