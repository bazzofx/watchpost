To help generate alerts for process learn stage run the below

```
for i in $(seq 5); do sudo systemd-run --quiet --wait /usr/bin/uname -s; done
```