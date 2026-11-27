import os, requests, time

URL = os.getenv(
    "KEV_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
_cache = {"ts":0, "data":set(), "records":{}}

def load():
    if time.time() - _cache["ts"] < 3600:
        return
    r = requests.get(URL, timeout=30)
    r.raise_for_status()
    j = r.json()
    rows = j.get("vulnerabilities", [])
    _cache["data"] = {x.get("cveID") for x in rows}
    _cache["records"] = {x.get("cveID"):x for x in rows}
    _cache["ts"] = time.time()

def lookup(cve):
    if not cve:
        return None
    load()
    return _cache["records"].get(cve)
