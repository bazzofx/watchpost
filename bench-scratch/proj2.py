"""Corrected projection for Items 1+3+4. No tests run.

KEY INSIGHT after the last run: Item 4 (TTL cache) is what actually bounds read cost,
because repeated metrics/dashboard calls hit cache (~0ms) regardless of hot-table size.
Retention (Item 1) only controls the size of the table behind a cache MISS. So after
1+3+4 the effective ceiling shifts from "read latency" to WRITE/INGEST CAPACITY."
"""
def interp_linear(rows):
    if rows <= 100000:
        return (95, 45)
    m_met = (2122 - 203) / (1000000 - 100000)
    m_dash = (1124 - 99) / (1000000 - 100000)
    return (203 + m_met*(rows-100000), 99 + m_dash*(rows-100000))

print("AFTER Items 1+3+4 — the binding limit is WRITE CAPACITY, not reads, for most volumes.")
print("Read side: cached metrics/dashboard ~0ms; only a cold cache-miss scans the hot window.\n")
print(f"{'devices':>8} | {'rate/dev':>8} | {'avg logs/s':>10} | {'write ok? (full 347/s)':>24} | {'write ok? (batched 19.5k/s)':>26} | {'hot 1d rows':>12} | {'cold-miss metrics (1d)':>22}")
print("-"*130)
for dev in [10, 100, 250, 500, 1000]:
    for r in [2000, 5000, 10000]:
        per_s = dev*r/3600
        hot1 = per_s*86400
        m,_ = interp_linear(hot1)
        okfull = "YES" if per_s <= 347 else "NO"
        okbulk = "YES" if per_s <= 19500 else "NO (over raw ceiling)"
        print(f"{dev:>8} | {r:>7,}/hr | {per_s:>9,.0f} | {okfull:>24} | {okbulk:>26} | {hot1:>12,.0f} | {m:>20,.0f}ms")
print()
print("Cold-miss scan is the only read cost left (metrics). Cache makes repeated loads ~0ms.")
print("Write ceiling unchanged by 1/3/4: full ingest 347/s, raw bulk ~19.5k/s, concurrent ~1.7k/s.")
