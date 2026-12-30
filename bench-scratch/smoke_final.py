import sys, os, tempfile, json
from pathlib import Path
sys.path.insert(0, '.')
os.environ['SIEM_PBKDF2_ITERATIONS'] = '1000'
from watchpost.config import Config
from watchpost import server
from types import SimpleNamespace

p = os.path.join(tempfile.mkdtemp(prefix='wp-smoke-'), 's.db')
cfg = Config.from_env(db_path=p, admin_password='abcd1234abcd', analyst_password='abcd1234abcd',
                      rate_limit_enabled=False)
app = server.App(cfg)

def fr(query=None, body=b''):
    return SimpleNamespace(app=app, conn=app.conn(), query=query or {}, body=body, status=200,
                           user={'username': 'admin', 'role': 'admin'}, extra_headers={})

events = [{'source': 's', 'host': 'h1', 'event_type': 'auth_failure', 'user': 'alice',
           'src_ip': '10.0.0.1', 'message': 'x'} for _ in range(50)]
req = fr(body=json.dumps({'source': 's', 'synthetic': True, 'events': events}).encode())
res = server.ingest_json(req); req.conn.close()
print('ingest result:', {k: res.get(k) for k in ('received', 'accepted', 'rejected')})

req = fr({}); e = server.events(req); req.conn.close()
print('events no filter total:', e.get('total'), 'len:', len(e.get('events', [])))
req = fr({'user': 'alice'}); print('events user:', server.events(req).get('total')); req.conn.close()
req = fr({'q': 'x'}); print('events q:', server.events(req).get('total')); req.conn.close()
req = fr({'host': 'h1'}); print('events host:', server.events(req).get('total')); req.conn.close()
req = fr({'q': 'user:alice event_type:auth_failure'}); print('hunt:', server.hunt_run(req).get('total')); req.conn.close()
req = fr(); m = server.metrics(req); print('metrics events_total:', m.get('events_total')); req.conn.close()
req = fr(); print('dashboard events_total:', server.dashboard(req).get('events_total')); req.conn.close()
print('SMOKE-OK')
