import json
from backend.db import get_db
from scanner.nmap import scan
from intelligence.nvd import find_cpe, cves_for_cpe
from intelligence.cve import parse_cve
from intelligence.epss import get_epss
from intelligence.kev import lookup as kev_lookup
from risk_engine.scoring import priority, severity
from risk_engine.remediation import generate
from ai_agent.agent import analyze

def log(con, aid, typ, msg):
    con.execute("INSERT INTO scan_events(assessment_id,event_type,message) VALUES(%s,%s,%s)", (aid,typ,msg))

def execute_assessment(aid):
    with get_db() as con:
        a = con.execute("SELECT * FROM assessments WHERE id=%s",(aid,)).fetchone()
        if not a: raise ValueError("Assessment not found")
        con.execute("UPDATE assessments SET status='running' WHERE id=%s",(aid,))
        log(con,aid,"scan","Assessment started")
        con.commit()

        assets = scan(a["target"])
        for asset in assets:
            ar = con.execute("""INSERT INTO assets(assessment_id,ip,hostname,os)
                                VALUES(%s,%s,%s,%s) RETURNING id""",
                             (aid,asset["ip"],asset["hostname"],asset["os"])).fetchone()
            asset_id = ar["id"]
            for svc in asset["services"]:
                sr = con.execute("""INSERT INTO services(asset_id,port,protocol,service,product,version)
                                    VALUES(%s,%s,%s,%s,%s,%s) RETURNING id""",
                                 (asset_id,svc["port"],svc["protocol"],svc["service"],
                                  svc["product"],svc["version"])).fetchone()
                sid = sr["id"]

                # Baseline exposure findings
                title=None; sev=None; impact=None; evidence=[]
                if svc["port"] == 23 or svc["service"].lower()=="telnet":
                    title="Telnet service exposed"; sev="High"; impact="Plaintext remote administration can expose credentials and increase attack surface."
                    evidence=[f"Observed open TCP/{svc['port']} with Telnet identification."]
                elif svc["port"] == 21 or svc["service"].lower()=="ftp":
                    title="FTP service exposed"; sev="Medium"; impact="FTP may expose credentials/data depending on configuration."
                    evidence=[f"Observed open TCP/{svc['port']} with FTP identification."]
                elif svc["port"] == 3389 or svc["service"].lower()=="ms-wbt-server":
                    title="RDP service exposed"; sev="Medium"; impact="Remote administration exposure increases attack surface."
                    evidence=[f"Observed open TCP/{svc['port']} with RDP identification."]
                elif svc["port"] == 445 or svc["service"].lower() in ("microsoft-ds","smb"):
                    title="SMB service exposed"; sev="Medium"; impact="SMB exposure can increase unauthorized-access and lateral-movement risk."
                    evidence=[f"Observed open TCP/{svc['port']} with SMB identification."]

                if title:
                    steps=generate(svc["service"],svc["product"],svc["version"])
                    con.execute("""INSERT INTO findings
                    (assessment_id,asset_id,service_id,title,severity,confidence,status,evidence,impact,remediation)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (aid,asset_id,sid,title,sev,95,"Potential",json.dumps(evidence),impact,"\n".join(steps)))

                # Intelligence correlation when a product fingerprint exists
                if svc["product"]:
                    try:
                        cpe=find_cpe(svc["product"],svc["version"])
                        if cpe:
                            con.execute("UPDATE services SET cpe=%s WHERE id=%s",(cpe,sid))
                            for raw in cves_for_cpe(cpe, limit=10):
                                parsed=parse_cve(raw.get("cve",{}))
                                if not parsed: continue
                                cve=parsed["cve"]
                                ep=get_epss(cve) or {}
                                kev=kev_lookup(cve)
                                cvss=parsed["cvss"] or 0
                                epss=ep.get("epss",0)
                                conf=75
                                pri=priority(cvss,epss,bool(kev),"internal",conf)
                                sev2=severity(cvss,bool(kev))
                                steps=generate(svc["service"],svc["product"],svc["version"],cve,bool(kev),kev)
                                evidence=[f"Nmap fingerprint: {svc['product']} {svc['version']}".strip(),
                                          f"CPE candidate: {cpe}"]
                                cur=con.execute("""INSERT INTO findings
                                (assessment_id,asset_id,service_id,title,severity,cve,cwe,cvss,epss,epss_percentile,kev,priority,confidence,status,evidence,impact,remediation,references_json)
                                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                                RETURNING id""",
                                (aid,asset_id,sid,parsed["description"][:180] or cve,sev2,cve,parsed["cwe"],
                                 cvss,ep.get("epss"),ep.get("percentile"),bool(kev),pri,conf,"Potential",
                                 json.dumps(evidence),"Potentially vulnerable product/version correlation.",
                                 "\n".join(steps),json.dumps(parsed["references"])))
                                fid=cur["id"]
                                fdict=dict(con.execute("SELECT * FROM findings WHERE id=%s",(fid,)).fetchone())
                                ai,provider=analyze(fdict)
                                con.execute("""UPDATE findings SET ai_summary=%s, ai_validation=%s,
                                               status=%s, confidence=%s WHERE id=%s""",
                                             (ai.get("summary"),ai.get("validation_status"),
                                              ai.get("validation_status","Potential"),ai.get("confidence",conf),fid))
                                con.execute("""INSERT INTO validations(finding_id,status,confidence,summary,provider)
                                               VALUES(%s,%s,%s,%s,%s)""",
                                             (fid,ai.get("validation_status","Potential"),
                                              ai.get("confidence",conf),ai.get("reasoning",""),provider))
                    except Exception as exc:
                        log(con,aid,"intelligence",f"Enrichment warning for {svc['product']}: {exc}")

        con.execute("UPDATE assessments SET status='completed',completed_at=now() WHERE id=%s",(aid,))
        log(con,aid,"scan","Assessment completed")
        con.commit()
        return {"assessment_id":aid,"status":"completed"}
