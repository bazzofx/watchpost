devices_list = [10, 100, 1000]
per_dev_rates = [5000, 10000]

# Measured capacities (this host, Watchpost/SQLite)
full_path_ingest = 347       # events/s full ingest (parse+store+detection)
raw_bulk = 19500             # events/s raw DB bulk insert
burst_concurrent = 1700      # events/s multi-device concurrent writers (1.4-2k range)

def fmt(v):
    if v >= 1e6:
        return f"{v/1e6:.2f}M"
    if v >= 1e3:
        return f"{v/1e3:.1f}k"
    return f"{v:.0f}"

print(f"{'devices':>8} | {'rate/device':>11} | {'logs/hr':>10} | {'logs/s':>8} | {'logs/day':>10} | {'time to 1M read-ceiling':>24}")
print("-"*95)
for dev in devices_list:
    for r in per_dev_rates:
        hr = dev*r
        per_s = hr/3600
        day = hr*24
        hours_to_1M = 1_000_000/per_s/3600
        h = f"{hours_to_1M:.1f}h"
        if hours_to_1M < 1:
            h = f"{hours_to_1M*60:.0f}min"
        print(f"{dev:>8} | {r:>10,}/hr | {fmt(hr):>10} | {per_s:>7,.0f} | {fmt(day):>10} | {h:>24}")

print()
print("vs measured capacity:")
print("  full ingest path = 347/s  | raw bulk insert = 19.5k/s | concurrent burst = ~1.7k/s")
print()
print("SQLite read degradation ceiling (metrics@1M rows = 2.1s, dashboard@1M = 1.1s)")
