def parse_cve(raw):
    if not raw:
        return None
    cve_id = raw.get("id")
    desc = ""
    for d in raw.get("descriptions",[]):
        if d.get("lang") == "en":
            desc = d.get("value","")
            break
    metrics = raw.get("metrics",{})
    cvss = None
    version = None
    for key in ("cvssMetricV40","cvssMetricV31","cvssMetricV30"):
        if metrics.get(key):
            m = metrics[key][0].get("cvssData",{})
            cvss = m.get("baseScore")
            version = m.get("version")
            if cvss is not None:
                break
    cwes = []
    for w in raw.get("weaknesses",[]):
        for d in w.get("description",[]):
            if d.get("lang") == "en":
                cwes.append(d.get("value"))
    refs = [x.get("url") for x in raw.get("references",[]) if x.get("url")]
    return {"cve":cve_id,"description":desc,"cvss":cvss,"cvss_version":version,
            "cwe":cwes[0] if cwes else None,"references":refs}
