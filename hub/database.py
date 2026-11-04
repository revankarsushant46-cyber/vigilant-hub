"""Hosted persistence adapter. Local hub processes do not create SQLite copies."""
import os
import requests

class HubStorage:
    def __init__(self):
        self.base = os.environ.get('VIGILANT_HUB_URL', 'https://telemetry-evaluation-hub.netlify.app').rstrip('/')
    def request(self, method, path, **kwargs):
        response = requests.request(method, self.base + path, timeout=60, **kwargs)
        response.raise_for_status()
        return response.json()
    def runs(self): return self.request('GET', '/api/v1/runs')
    def failures(self, run_id):
        from urllib.parse import quote
        return self.request('GET', '/api/v1/runs/' + quote(run_id, safe='') + '/failures')
    def upload(self, filename, contents):
        return self.request('POST', '/api/v1/telemetry/upload', files={'file': (filename, contents, 'application/x-ndjson')})
