import os, requests, re, time

BASE = os.getenv("NVD_BASE_URL","https://services.nvd.nist.gov/rest/json")
API_KEY = os.getenv("NVD_API_KEY","")

def _get(path, params=None):
    headers = {"User-Agent":"VulnSight/0.4 (authorized-security-assessment)"}
    if API_KEY:
        headers["apiKey"] = API_KEY
    r = requests.get(BASE.rstrip("/") + "/" + path.lstrip("/"),
                     params=params or {}, headers=headers, timeout=30)
    if r.status_code == 429:
        time.sleep(5)
        r = requests.get(r.url, headers=headers, timeout=30)
    r.raise_for_status()
    return r.json()

def normalize(s):
    return re.sub(r"[^a-z0-9]+","", (s or "").lower())

def find_cpe(product, version=""):
    if not product:
        return None
    data = _get("/cpes/2.0", {"keywordSearch": product, "resultsPerPage": 20})
    products = data.get("products", [])
    pnorm = normalize(product)
    best = None
    best_score = -1
    for item in products:
        c = item.get("cpe", {})
        name = c.get("cpeName","")
        title = " ".join(x.get("title","") for x in c.get("titles",[]))
        score = 0
        if pnorm and pnorm in normalize(title): score += 3
        if version and version in name: score += 3
        if pnorm in normalize(name): score += 2
        if score > best_score:
            best_score, best = score, name
    return best if best_score >= 2 else None

def cves_for_cpe(cpe, limit=20):
    if not cpe:
        return []
    data = _get("/cves/2.0", {"cpeName": cpe, "resultsPerPage": limit})
    return data.get("vulnerabilities", [])

def cve_details(cve_id):
    data = _get("/cves/2.0", {"cveId": cve_id, "resultsPerPage": 1})
    vs = data.get("vulnerabilities", [])
    return vs[0].get("cve", {}) if vs else {}
