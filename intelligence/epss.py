import os, requests

URL = os.getenv("EPSS_URL","https://api.first.org/data/v1/epss")

def get_epss(cve):
    if not cve:
        return None
    r = requests.get(URL, params={"cve":cve}, timeout=20)
    r.raise_for_status()
    rows = r.json().get("data",[])
    if not rows:
        return None
    return {
        "epss": float(rows[0]["epss"]),
        "percentile": float(rows[0]["percentile"])
    }
