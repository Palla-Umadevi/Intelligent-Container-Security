
from flask import Blueprint, jsonify, request

from database.models import db, Scan, Finding, RiskAssessment
from risk_engine.scoring import calculate_risk
from recommendations.engine import generate_recommendation

risk_bp = Blueprint("risk_assessment", __name__)


@risk_bp.route(
    "/api/scan/<int:scan_id>/assess-risk",
    methods=["POST"]
)
def assess_scan_risk(scan_id):

    scan = db.session.get(Scan, scan_id)

    if scan is None:
        return jsonify({"error": "Scan not found."}), 404

    if scan.status != "Completed":
        return jsonify({
            "error": "Only completed scans can be assessed."
        }), 400

    data = request.get_json(silent=True) or {}

    required_fields = [
        "environment",
        "network",
        "exploitability",
        "criticality",
        "data_sensitivity"
    ]

    missing = [
        field for field in required_fields
        if field not in data
    ]

    if missing:
        return jsonify({
            "error": "Missing required context fields.",
            "missing_fields": missing
        }), 400

    if not all(
        isinstance(data[field], str)
        for field in required_fields
    ):
        return jsonify({
            "error": "All context values must be strings."
        }), 400

    environment = data["environment"].strip().upper()
    network = data["network"].strip().upper()
    exploitability = data["exploitability"].strip().upper()
    criticality = data["criticality"].strip().upper()
    data_sensitivity = data["data_sensitivity"].strip().upper()

    if environment not in [
        "DEVELOPMENT", "TESTING", "PRODUCTION"
    ]:
        return jsonify({"error": "Invalid environment."}), 400

    findings = Finding.query.filter_by(scan_id=scan_id).all()

    assessments = []

    try:
        for finding in findings:

            # Calculate contextual risk
            result = calculate_risk(
                severity=finding.severity or "UNKNOWN",
                network=network,
                exploitability=exploitability,
                criticality=criticality,
                data_sensitivity=data_sensitivity
            )

            finding.risk_score = result["risk_score"]
            finding.risk_level = result["risk_level"]

            # Generate and save remediation
            recommendation = generate_recommendation(finding)
            finding.remediation = recommendation

            # Store risk assessment history
            assessment = RiskAssessment(
                finding_id=finding.id,
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                factors=result["factors"],
                model_version=result["model_version"],
                deployment_context={
                    "environment": environment,
                    "network": network,
                    "exploitability": exploitability,
                    "criticality": criticality,
                    "data_sensitivity": data_sensitivity
                }
            )

            db.session.add(assessment)

            assessments.append({
                "finding_id": finding.id,
                "title": finding.title,
                "severity": finding.severity,
                "risk_score": result["risk_score"],
                "risk_level": result["risk_level"],
                "factors": result["factors"],
                "model_version": result["model_version"],
                "remediation": recommendation
            })

        db.session.commit()

    except ValueError as error:
        db.session.rollback()
        return jsonify({"error": str(error)}), 400

    except Exception:
        db.session.rollback()
        raise

    assessments.sort(
        key=lambda item: item["risk_score"],
        reverse=True
    )

    return jsonify({
        "message": "Risk assessment and remediation completed.",
        "scan_id": scan_id,
        "image_or_target": scan.target_name,
        "total_assessed": len(assessments),
        "risk_model": "1.0",
        "context": {
            "environment": environment,
            "network": network,
            "exploitability": exploitability,
            "criticality": criticality,
            "data_sensitivity": data_sensitivity
        },
        "ranked_findings": assessments
    }), 200
