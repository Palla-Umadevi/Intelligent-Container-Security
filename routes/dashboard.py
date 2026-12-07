import csv
import io
import json
from datetime import datetime
from flask import Blueprint, jsonify, request, Response, current_app, make_response
from database.models import db, Scan, Finding
from recommendations.engine import generate_recommendation

dashboard_bp = Blueprint("dashboard", __name__)


def serialize_finding(finding):
    # Older scans may predate remediation generation. Backfill safely on read.
    if not finding.remediation:
        finding.remediation = generate_recommendation(finding)
        db.session.commit()

    return {
        "id": finding.id,
        "scan_id": finding.scan_id,
        "title": finding.title,
        "category": finding.category,
        "severity": finding.severity,
        "description": finding.description,
        "package_name": finding.package_name,
        "installed_version": finding.installed_version,
        "fixed_version": finding.fixed_version,
        "vulnerability_id": finding.vulnerability_id,
        "risk_score": finding.risk_score,
        "risk_level": finding.risk_level,
        "remediation": finding.remediation,
        "target_name": finding.scan.target_name
    }


@dashboard_bp.route("/api/dashboard", methods=["GET"])
def dashboard_data():
    all_findings = Finding.query.all()
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNASSESSED": 0}
    for finding in all_findings:
        level = (finding.risk_level or "UNASSESSED").upper()
        risk_counts[level if level in risk_counts else "UNASSESSED"] += 1

    recent_findings = Finding.query.order_by(Finding.id.desc()).limit(8).all()
    recent_scans = Scan.query.order_by(Scan.id.desc()).limit(8).all()

    return jsonify({
        "total_scans": Scan.query.count(),
        "total_findings": len(all_findings),
        "risk_counts": risk_counts,
        "recent_findings": [serialize_finding(f) for f in recent_findings],
        "recent_scans": [{
            "id": s.id, "scan_type": s.scan_type, "target_name": s.target_name,
            "status": s.status, "total_findings": s.total_findings,
            "started_at": s.started_at.isoformat() if s.started_at else None
        } for s in recent_scans]
    })


@dashboard_bp.route("/api/findings", methods=["GET"])
def get_all_findings():
    query = Finding.query
    scan_id = request.args.get("scan_id", type=int)
    if scan_id is not None:
        if db.session.get(Scan, scan_id) is None:
            return jsonify({"error": "Scan not found."}), 404
        query = query.filter(Finding.scan_id == scan_id)

    findings = query.order_by(Finding.id.desc()).all()
    return jsonify({"scan_id": scan_id, "findings": [serialize_finding(f) for f in findings]})


@dashboard_bp.route("/api/findings/<int:finding_id>", methods=["GET"])
def get_finding_details(finding_id):
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        return jsonify({"error": "Finding not found"}), 404
    return jsonify({"finding": serialize_finding(finding)})


@dashboard_bp.route("/api/history", methods=["GET"])
def get_scan_history():
    scans = Scan.query.order_by(Scan.id.desc()).all()
    return jsonify({"scans": [{
        "id": s.id, "scan_type": s.scan_type, "target_name": s.target_name,
        "status": s.status, "total_findings": s.total_findings,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None
    } for s in scans]})


@dashboard_bp.route("/api/analytics", methods=["GET"])
def analytics():
    scans = Scan.query.order_by(Scan.id.asc()).all()
    findings = Finding.query.all()
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNASSESSED": 0}
    targets = {}
    for f in findings:
        level = (f.risk_level or "UNASSESSED").upper()
        risk_counts[level if level in risk_counts else "UNASSESSED"] += 1
        targets[f.scan.target_name] = targets.get(f.scan.target_name, 0) + 1

    by_day = {}
    for scan in scans:
        day = scan.started_at.date().isoformat() if scan.started_at else "Unknown"
        by_day[day] = by_day.get(day, 0) + 1

    top_targets = sorted(targets.items(), key=lambda x: x[1], reverse=True)[:5]
    return jsonify({
        "risk_counts": risk_counts,
        "scan_trend": [{"date": k, "scans": v} for k, v in sorted(by_day.items())],
        "top_targets": [{"target": k, "findings": v} for k, v in top_targets],
        "completed_scans": sum(1 for s in scans if s.status == "Completed"),
        "failed_scans": sum(1 for s in scans if s.status == "Failed")
    })


def finding_signature(finding):
    return (finding.vulnerability_id or finding.title or "").strip().lower(), (finding.package_name or "").strip().lower()


@dashboard_bp.route("/api/scans/compare", methods=["GET"])
def compare_scans():
    scan_a_id = request.args.get("scan_a", type=int)
    scan_b_id = request.args.get("scan_b", type=int)
    if not scan_a_id or not scan_b_id or scan_a_id == scan_b_id:
        return jsonify({"error": "Choose two different scan IDs."}), 400

    scan_a, scan_b = db.session.get(Scan, scan_a_id), db.session.get(Scan, scan_b_id)
    if not scan_a or not scan_b:
        return jsonify({"error": "One or both scans were not found."}), 404

    a_items = Finding.query.filter_by(scan_id=scan_a_id).all()
    b_items = Finding.query.filter_by(scan_id=scan_b_id).all()
    a_map = {finding_signature(f): f for f in a_items}
    b_map = {finding_signature(f): f for f in b_items}
    new_items = [serialize_finding(b_map[k]) for k in b_map.keys() - a_map.keys()]
    fixed_items = [serialize_finding(a_map[k]) for k in a_map.keys() - b_map.keys()]
    recurring_items = [serialize_finding(b_map[k]) for k in b_map.keys() & a_map.keys()]

    return jsonify({
        "scan_a": {"id": scan_a.id, "target": scan_a.target_name, "findings": len(a_items)},
        "scan_b": {"id": scan_b.id, "target": scan_b.target_name, "findings": len(b_items)},
        "new_findings": new_items,
        "fixed_findings": fixed_items,
        "recurring_findings": recurring_items
    })


@dashboard_bp.route("/api/scans/<int:scan_id>/report/<report_format>", methods=["GET"])
def export_scan_report(scan_id, report_format):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({"error": "Scan not found."}), 404
    findings = Finding.query.filter_by(scan_id=scan_id).order_by(Finding.id.asc()).all()
    records = [serialize_finding(f) for f in findings]
    filename = f"container-security-scan-{scan_id}"

    if report_format == "json":
        payload = {"scan": {"id": scan.id, "type": scan.scan_type, "target": scan.target_name,
                            "status": scan.status, "started_at": scan.started_at.isoformat() if scan.started_at else None},
                   "findings": records}
        return Response(json.dumps(payload, indent=2), mimetype="application/json",
                        headers={"Content-Disposition": f"attachment; filename={filename}.json"})

    if report_format == "csv":
        output = io.StringIO()
        fields = ["id", "title", "category", "severity", "vulnerability_id", "package_name",
                  "installed_version", "fixed_version", "risk_score", "risk_level", "remediation"]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename={filename}.csv"})

    if report_format == "pdf":
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from xml.sax.saxutils import escape

        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), rightMargin=12*mm,
                                leftMargin=12*mm, topMargin=12*mm, bottomMargin=12*mm)
        styles = getSampleStyleSheet()
        small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=7, leading=9)
        story = [Paragraph("Container Security Assessment Report", styles["Title"]),
                 Paragraph(f"Scan #{scan.id} | {escape(scan.scan_type)} | {escape(scan.target_name)}", styles["Heading2"]),
                 Paragraph(f"Status: {escape(scan.status)} | Total findings: {len(records)}", styles["BodyText"]),
                 Spacer(1, 8)]
        rows = [[Paragraph(x, small) for x in ["Finding", "Risk", "CVE / ID", "Package", "Recommended remediation"]]]
        for item in records:
            rows.append([Paragraph(escape(str(item.get("title") or "")), small),
                         Paragraph(escape(f"{item.get('risk_level') or 'Unassessed'} / {item.get('risk_score') if item.get('risk_score') is not None else '—'}"), small),
                         Paragraph(escape(str(item.get("vulnerability_id") or "—")), small),
                         Paragraph(escape(str(item.get("package_name") or "—")), small),
                         Paragraph(escape(str(item.get("remediation") or "Not available")), small)])
        table = Table(rows, colWidths=[65*mm, 25*mm, 35*mm, 35*mm, 105*mm], repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#e8eef5")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.HexColor("#17324d")),
            ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#d5dde6")),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.white, colors.HexColor("#f7f9fc")]),
            ("LEFTPADDING", (0,0), (-1,-1), 5), ("RIGHTPADDING", (0,0), (-1,-1), 5),
            ("TOPPADDING", (0,0), (-1,-1), 5), ("BOTTOMPADDING", (0,0), (-1,-1), 5)
        ]))
        story.append(table)
        doc.build(story)
        buffer.seek(0)
        return Response(buffer.getvalue(), mimetype="application/pdf",
                        headers={"Content-Disposition": f"attachment; filename={filename}.pdf"})

    return jsonify({"error": "Unsupported report format. Use pdf, csv or json."}), 400
