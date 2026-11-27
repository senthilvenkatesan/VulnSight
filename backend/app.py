import os, json
from pathlib import Path
from flask import Flask, request, jsonify, send_file
from dotenv import load_dotenv
load_dotenv()

from backend.db import init_db, get_db
from scanner.nmap import valid_target
from worker.celery_app import run_assessment
from reporting.pdf import build_pdf

app=Flask(__name__)
REPORTS=Path("reports"); REPORTS.mkdir(exist_ok=True)

@app.get("/health")
def health():
    return jsonify({"status":"ok","version":"0.4"})

@app.get("/api/dashboard")
def dashboard():
    with get_db() as con:
        stats = {
            "assessments": con.execute("SELECT count(*) AS n FROM assessments").fetchone()["n"],
            "assets": con.execute("SELECT count(*) AS n FROM assets").fetchone()["n"],
            "services": con.execute("SELECT count(*) AS n FROM services").fetchone()["n"],
            "findings": con.execute("SELECT count(*) AS n FROM findings").fetchone()["n"],
            "critical": con.execute("SELECT count(*) AS n FROM findings WHERE severity='Critical'").fetchone()["n"],
            "high": con.execute("SELECT count(*) AS n FROM findings WHERE severity='High'").fetchone()["n"],
            "kev": con.execute("SELECT count(*) AS n FROM findings WHERE kev=true").fetchone()["n"]
        }
        recent=con.execute("SELECT * FROM assessments ORDER BY id DESC LIMIT 20").fetchall()
        top=con.execute("""SELECT f.*,a.ip,s.port,s.product,s.version
                           FROM findings f LEFT JOIN assets a ON a.id=f.asset_id
                           LEFT JOIN services s ON s.id=f.service_id
                           ORDER BY f.priority DESC NULLS LAST LIMIT 15""").fetchall()
    return jsonify({"stats":stats,"recent":[dict(x) for x in recent],"top":[dict(x) for x in top]})

@app.post("/api/assessments")
def create():
    d=request.get_json(silent=True) or {}
    name=str(d.get("name","")).strip()
    target=str(d.get("target","")).strip()
    if not name or not valid_target(target):
        return jsonify(error="Invalid name or target"),400
    with get_db() as con:
        row=con.execute("""INSERT INTO assessments(name,target,status)
                           VALUES(%s,%s,'queued') RETURNING id""",(name,target)).fetchone()
        con.commit()
        aid=row["id"]
    run_assessment.delay(aid)
    return jsonify({"assessment_id":aid,"status":"queued"}),202

@app.get("/api/assessments/<int:aid>")
def assessment(aid):
    with get_db() as con:
        a=con.execute("SELECT * FROM assessments WHERE id=%s",(aid,)).fetchone()
        if not a:return jsonify(error="Not found"),404
        assets=con.execute("SELECT * FROM assets WHERE assessment_id=%s ORDER BY ip",(aid,)).fetchall()
        findings=con.execute("""SELECT f.*,a.ip,s.port,s.protocol,s.service,s.product,s.version,s.cpe
                                FROM findings f LEFT JOIN assets a ON a.id=f.asset_id
                                LEFT JOIN services s ON s.id=f.service_id
                                WHERE f.assessment_id=%s ORDER BY f.priority DESC NULLS LAST""",(aid,)).fetchall()
        events=con.execute("SELECT * FROM scan_events WHERE assessment_id=%s ORDER BY id",(aid,)).fetchall()
    return jsonify({"assessment":dict(a),"assets":[dict(x) for x in assets],
                    "findings":[dict(x) for x in findings],"events":[dict(x) for x in events]})

@app.get("/api/findings/<int:fid>")
def finding(fid):
    with get_db() as con:
        f=con.execute("""SELECT f.*,a.ip,s.port,s.protocol,s.service,s.product,s.version,s.cpe
                         FROM findings f LEFT JOIN assets a ON a.id=f.asset_id
                         LEFT JOIN services s ON s.id=f.service_id WHERE f.id=%s""",(fid,)).fetchone()
        v=con.execute("SELECT * FROM validations WHERE finding_id=%s ORDER BY id DESC",(fid,)).fetchall()
    if not f:return jsonify(error="Not found"),404
    d=dict(f); d["validations"]=[dict(x) for x in v]
    return jsonify(d)

@app.get("/api/assessments/<int:aid>/report")
def report(aid):
    with get_db() as con:
        a=con.execute("SELECT * FROM assessments WHERE id=%s",(aid,)).fetchone()
        assets=con.execute("SELECT * FROM assets WHERE assessment_id=%s",(aid,)).fetchall()
        findings=con.execute("""SELECT f.*,a.ip,s.port,s.protocol,s.product,s.version
                                FROM findings f LEFT JOIN assets a ON a.id=f.asset_id
                                LEFT JOIN services s ON s.id=f.service_id
                                WHERE f.assessment_id=%s ORDER BY f.priority DESC NULLS LAST""",(aid,)).fetchall()
    if not a:return jsonify(error="Not found"),404
    out=[]
    for x in findings:
        d=dict(x)
        d["evidence"]=d.get("evidence") or []
        d["remediation_steps"]=(d.get("remediation") or "").splitlines()
        out.append(d)
    path=REPORTS/f"VulnSight-{aid}.pdf"
    build_pdf(path,dict(a),[dict(x) for x in assets],out)
    return send_file(path,as_attachment=True,download_name=path.name)

if __name__=="__main__":
    init_db()
    app.run(host=os.getenv("FLASK_HOST","0.0.0.0"),port=int(os.getenv("FLASK_PORT","5000")))
