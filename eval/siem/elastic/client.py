"""Minimal HTTP client for Elasticsearch and Kibana, standard library only.

Reads from the environment: ES_URL, KIBANA_URL, ES_USER (default elastic), ES_PASSWORD, ES_INSECURE=1 (skip TLS
verification). Credentials go in the Authorization header only; they are never printed or written to a file.
"""
import base64
import json
import os
import ssl
import time
import urllib.error
import urllib.request


class HTTPError(Exception):
    def __init__(self, code, text):
        super().__init__(f"HTTP {code}: {text[:2000]}")
        self.code = code
        self.text = text


class Client:
    def __init__(self, base_env, kibana=False):
        self.base = os.environ[base_env].rstrip("/")
        self.kibana = kibana
        user = os.environ.get("ES_USER", "elastic")
        pw = os.environ.get("ES_PASSWORD", "")
        self.auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() if pw else None
        self.ctx = ssl.create_default_context()
        if os.environ.get("ES_INSECURE") == "1":
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def call(self, method, path, body=None, ctype="application/json", ok404=False, retries=4, timeout=900,
             headers=None):
        if body is not None and not isinstance(body, (bytes, str)):
            body = json.dumps(body)
        if isinstance(body, str):
            body = body.encode("utf-8")
        for attempt in range(retries):
            req = urllib.request.Request(self.base + path, data=body, method=method)
            if self.auth:
                req.add_header("Authorization", self.auth)
            req.add_header("Content-Type", ctype)
            req.add_header("Accept", "application/json")
            if self.kibana:
                req.add_header("kbn-xsrf", "simple-events-eval")
                req.add_header("x-elastic-internal-origin", "Kibana")
                req.add_header("elastic-api-version", "2023-10-31" if path.startswith("/api/") else "1")
            for k, v in (headers or {}).items():
                req.add_header(k, v)
            try:
                with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as r:
                    raw = r.read()
                return json.loads(raw) if raw.strip() else None
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                if ok404 and e.code == 404:
                    return None
                if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                    time.sleep(10 * (attempt + 1))  # a busy single-node stack times out; retry
                    continue
                raise HTTPError(e.code, f"{method} {path}: {text}")
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < retries - 1:
                    time.sleep(10 * (attempt + 1))
                    continue
                raise HTTPError(0, f"{method} {path}: {e}")


def es():
    return Client("ES_URL")


def kibana():
    return Client("KIBANA_URL", kibana=True)


def load_pins(path):
    pins = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            pins[k] = v
    return pins


def scan(client, index, query, source, size=2000, sort=None):
    """Yield every hit of a search with search_after (needs a point in time for a stable order)."""
    pit = client.call("POST", f"/{index}/_pit?keep_alive=5m&ignore_unavailable=true")["id"]
    after = None
    try:
        while True:
            body = {"size": size, "query": query, "_source": source, "pit": {"id": pit, "keep_alive": "5m"},
                    "sort": sort or [{"_shard_doc": "asc"}], "track_total_hits": False}
            if after:
                body["search_after"] = after
            r = client.call("POST", "/_search", body)
            pit = r.get("pit_id", pit)
            hits = r["hits"]["hits"]
            if not hits:
                return
            yield from hits
            after = hits[-1]["sort"]
    finally:
        try:
            client.call("DELETE", "/_pit", {"id": pit})
        except HTTPError:
            pass
