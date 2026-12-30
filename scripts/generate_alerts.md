To help generate alerts for process learn stage run the below

```
for i in $(seq 5); do sudo systemd-run --quiet --wait /usr/bin/uname -s; done
```

# Alert ideas 

## Seeting up stage
summary:
creating a file on /tmp or /tmp 
then making that file executable

ie:
touch bytes > /tmp/file
chmod +x bytes > /tmp/file

logic:
here we care to monitor `touch` or `> /tmp`
followed by `chmod` and `/tmp`