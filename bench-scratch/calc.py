devices = 100
per_dev = 50000
hrly = per_dev*devices
per_s = hrly/3600
print('Total logs/hr:', hrly, '=', f'{hrly/1e6:.2f}M/hr')
print('Logs/sec avg:', f'{per_s:.0f}')
print('Logs/day:', hrly*24, '=', f'{hrly*24/1e6:.1f}M/day')
print()
print('Measured full-path ingest:      347/s  -> need', per_s, '/s :', 'NO' if 347 < per_s else 'YES', f'(needs {per_s/347:.1f}x current)')
print('Measured raw bulk insert:  ~19500/s     -> :', 'YES' if 19500 > per_s else 'NO')
print('Measured multi-device bursts (~1.7k/s)-> :', 'YES' if 1700 > per_s else 'NO', '(marginal)')
print()
hours_to_1M = 1_000_000/per_s/3600
print(f'Time to reach 1M-row read-degradation ceiling at {per_s:.0f}/s: {hours_to_1M:.2f} hours')
print('DB growth/day at 1.25KB/row:', f'{per_s*3600*24*1250/1e9:.2f} GB/day')
