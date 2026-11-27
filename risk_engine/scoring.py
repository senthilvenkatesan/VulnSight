def priority(cvss=0, epss=0, kev=False, exposure="internal", confidence=0):
    cvss = float(cvss or 0)
    epss = float(epss or 0)
    confidence = float(confidence or 0) / 100
    base = min(60, cvss * 6)
    exploit = min(20, epss * 20)
    kev_score = 15 if kev else 0
    exposure_score = 5 if exposure == "external" else 2
    return round(min(100, (base + exploit + kev_score + exposure_score) * (0.5 + 0.5*confidence)), 2)

def severity(cvss, kev=False):
    if kev or (cvss or 0) >= 9:
        return "Critical"
    if (cvss or 0) >= 7:
        return "High"
    if (cvss or 0) >= 4:
        return "Medium"
    return "Low"
