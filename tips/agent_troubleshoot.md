
# Agent Troubleshoot

```bash
systemctl status watchpost-shipper
```

If you notice the agent dissapeared out of nowhere from the console
but the service still running on the server
check DNS

```bash
echo '192.168.8.229 watchpost.homelab.local' | sudo tee -a /etc/hosts && sudo systemctl restart watchpost-shipper"
```