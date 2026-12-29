# Country data

- `ip-country.bin.gz`: address ranges to ISO country codes, built by `scripts/build_ip_country.py` from
  `ip2country-v4.tsv.gz` and `ip2country-v6.tsv.gz` at https://iptoasn.com (public domain, PDDL v1.0).
  `watchpost/geocountry.py` reads it from disk; no lookup leaves the machine. The file date is in its header.
- `countries.csv`: ISO code, English name, and the approximate middle of the country (latitude, longitude).

To refresh: download the two lists, then run
`python scripts/build_ip_country.py ip2country-v4.tsv.gz ip2country-v6.tsv.gz` and restart Watchpost.
