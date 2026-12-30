#!/usr/bin/env bash
set -u
echo "== targets reachable on samurai =="
for p in / /blog/index.html /about.html /login /admin /api/items /user/profile /blog/index.html?id=1; do
  printf "%-30s " "$p"
  curl -sk -o /dev/null -w "%{http_code}" --max-time 6 "http://samurai.homelab.local$p" 2>&1
  echo
done
echo
echo "== engagement tools present? =="
for t in sqlmap ffuf gobuster nuclei hydra nmap nikto whatweb dirb msfconsole sqlite3; do
  printf "%-20s " "$t"
  if command -v "$t" >/dev/null 2>&1; then echo yes; else echo no; fi
done
echo
echo "== wordlists available =="
ls -d /usr/share/wordlists 2>/dev/null
ls /usr/share/wordlists 2>/dev/null | head
