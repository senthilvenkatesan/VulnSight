import os, json

SYSTEM = """You are VulnSight's evidence-grounded security analysis assistant.
Analyze only the supplied scanner evidence. Never invent facts, CVEs, versions, exploits,
credentials, or successful compromise. Do not provide exploit payloads or instructions for
unauthorized exploitation. Return concise JSON with:
summary, validation_status, confidence, reasoning, remediation_notes.
Allowed validation_status: Confirmed, Potential, Inconclusive.
"""

def deterministic(finding):
    ev = finding.get("evidence") or []
    if ev:
        return {
            "summary": "The finding is supported by recorded scanner evidence.",
            "validation_status": "Confirmed" if finding.get("status") == "Potential" else finding.get("status"),
            "confidence": min(99, max(50, float(finding.get("confidence") or 50))),
            "reasoning": "Validation is based only on the observed service/version evidence.",
            "remediation_notes": finding.get("remediation","")
        }
    return {
        "summary": "Insufficient evidence to validate the finding.",
        "validation_status": "Inconclusive",
        "confidence": 30,
        "reasoning": "No scanner evidence was supplied.",
        "remediation_notes": finding.get("remediation","")
    }

def analyze(finding):
    key = os.getenv("OPENAI_API_KEY")
    if not key:
        return deterministic(finding), "deterministic"

    try:
        from openai import OpenAI
        client = OpenAI(api_key=key, base_url=os.getenv("AI_BASE_URL") or None)
        prompt = json.dumps({
            "finding": {k:finding.get(k) for k in [
                "title","severity","cve","cwe","cvss","epss","kev","confidence",
                "status","evidence","impact","remediation"
            ]},
            "instruction": "Ground every statement in the supplied evidence."
        })
        r = client.chat.completions.create(
            model=os.getenv("AI_MODEL","gpt-4.1-mini"),
            temperature=0,
            response_format={"type":"json_object"},
            messages=[{"role":"system","content":SYSTEM},{"role":"user","content":prompt}]
        )
        obj = json.loads(r.choices[0].message.content)
        return obj, "ai"
    except Exception:
        return deterministic(finding), "deterministic-fallback"
