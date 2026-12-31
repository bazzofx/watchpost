
# NGINX LOG FORMAT IDEAL
(not yet tested)

```bash
log_format security '$server_name $remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" '
                    'host="$host" rt=$request_time urt="$upstream_response_time" '
                    'us="$upstream_status" rl=$request_length '
                    'xff="$http_x_forwarded_for" rid=$request_id';

access_log /var/log/nginx/access.log security;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

## What it improves

Field	Why
$server_name first	WatchPost reads it as the destination site, which the standard combined format doesn't record
host="$host"	The name the client actually asked for, which shows guessing of virtual hosts
rt, urt, us	Slow responses and backend errors, useful for spotting injection attempts and floods
rl	Unusually large requests
xff, rid	Proxy chain, and an ID to match with your application logs