from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER

def build_pdf(path, assessment, assets, findings):
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverX", parent=styles["Title"], alignment=TA_CENTER, fontSize=24, spaceAfter=24))
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=36,rightMargin=36,topMargin=36,bottomMargin=36)
    story = [
        Spacer(1,90), Paragraph("VULNSIGHT", styles["CoverX"]),
        Paragraph("Automated Vulnerability Assessment Report", styles["Title"]),
        Spacer(1,16), Paragraph(f"Assessment: {assessment['name']}", styles["BodyText"]),
        Paragraph(f"Target: {assessment['target']}", styles["BodyText"]),
        PageBreak(),
        Paragraph("Executive Summary", styles["Heading1"])
    ]
    counts = {x:sum(1 for f in findings if f["severity"]==x) for x in ["Critical","High","Medium","Low"]}
    story.append(Paragraph(
        f"Assets: {len(assets)} | Findings: {len(findings)} | "
        f"Critical: {counts['Critical']} | High: {counts['High']} | "
        f"Medium: {counts['Medium']} | Low: {counts['Low']}", styles["BodyText"]))
    story.append(Spacer(1,15))
    story.append(Paragraph(
        "Assessment method: authorized Nmap discovery, service fingerprinting, vulnerability-intelligence "
        "correlation, risk enrichment, evidence validation and remediation guidance.", styles["BodyText"]))
    story.append(PageBreak())
    story.append(Paragraph("Findings", styles["Heading1"]))
    for f in findings:
        story.append(Paragraph(f"{f['severity']} — {f['title']}", styles["Heading2"]))
        rows = [
            ["Asset", f.get("ip","-")], ["Port", f"{f.get('port','-')}/{f.get('protocol','-')}"],
            ["Product", f.get("product") or "-"], ["Version", f.get("version") or "-"],
            ["CVE", f.get("cve") or "-"], ["CWE", f.get("cwe") or "-"],
            ["CVSS", str(f.get("cvss") or "-")], ["EPSS", str(f.get("epss") or "-")],
            ["KEV", "Yes" if f.get("kev") else "No"],
            ["Priority", str(f.get("priority") or "-")],
            ["Validation", f.get("status") or "-"]
        ]
        t=Table(rows,colWidths=[120,390])
        t.setStyle(TableStyle([("GRID",(0,0),(-1,-1),.25,colors.grey),
                               ("BACKGROUND",(0,0),(0,-1),colors.HexColor("#eeeeee")),
                               ("FONTSIZE",(0,0),(-1,-1),8)]))
        story += [t, Spacer(1,8)]
        story.append(Paragraph("Evidence", styles["Heading3"]))
        for e in f.get("evidence",[]):
            story.append(Paragraph(str(e), styles["BodyText"]))
        story.append(Paragraph("Impact", styles["Heading3"]))
        story.append(Paragraph(f.get("impact") or "-", styles["BodyText"]))
        story.append(Paragraph("Remediation", styles["Heading3"]))
        for r in f.get("remediation_steps",[]):
            story.append(Paragraph("• " + r, styles["BodyText"]))
        if f.get("ai_summary"):
            story.append(Paragraph("AI Analysis", styles["Heading3"]))
            story.append(Paragraph(f["ai_summary"], styles["BodyText"]))
        story.append(PageBreak())
    doc.build(story)
