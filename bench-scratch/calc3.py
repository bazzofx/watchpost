devices_list = [10, 100, 1000]
per_dev_rates = [2000]

# Measured capacities (this host, Watchpost/SQLite)
full_path_ingest = 347       # events/s full ingest (parse+store+detection)
raw_bulk = 19500             # events/s raw DB bulk insert
burst_concurrent = 1700      # events/s multi-device concurrent writers

def fmt(v):
    if v >= 1e6:
        return f"{v/1e6:.2f}M"
    if v >= 1e3:
        return f"{v/1e3:.1f}k"
    return f"{v:.0f}"

print(f"{'devices':>8} | {'rate/device':>9} | {'logs/hr':>9} | {'logs/s':>8} | {'logs/day':>9} | {'% of full ingest path':>20}")
print("-"*88)
for dev in devices_list:
    r = 2000
    hr = dev*r
    per_s = hr/3600
    day = hr*24
    pct = per_s/full_path_ingest*100
    print(f"{dev:>8} | {r:>8,}/hr | {fmt(hr):>9} | {per_s:>7,.1f} | {fmt(day):>9} | {pct:>18.1f}%")

print()
print("Measured capacity: full ingest path = 347/s | raw bulk = 19.5k/s | concurrent burst ~1.7k/s")
