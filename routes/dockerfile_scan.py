
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from database.models import db, Scan, Finding
from scanner.dockerfile_scanner import (
    scan_dockerfile,
    DockerfileScannerError
)

dockerfile_scan_bp = Blueprint("dockerfile_scan", __name__)


@dockerfile_scan_bp.route("/api/scan/dockerfile", methods=["POST"])
def scan_dockerfile_api():

    uploaded_file = request.files.get("file")

    if uploaded_file is None or not uploaded_file.filename:
        return jsonify({"error": "Please upload a Dockerfile."}), 400

    original_name = Path(uploaded_file.filename).name

    if not (
        original_name.lower() == "dockerfile"
        or original_name.lower().endswith(".dockerfile")
    ):
        return jsonify({
            "error": "Upload a file named Dockerfile or ending in .dockerfile."
        }), 400

    content = uploaded_file.read()

    if not content:
        return jsonify({"error": "The uploaded Dockerfile is empty."}), 400

    if len(content) > 1024 * 1024:
        return jsonify({
            "error": "Dockerfile must be smaller than 1 MB."
        }), 400

    upload_directory = Path(current_app.config["UPLOAD_FOLDER"])
    upload_directory.mkdir(parents=True, exist_ok=True)

    saved_path = upload_directory / f"Dockerfile_{uuid.uuid4().hex}"

    scan = Scan(
        scan_type="Dockerfile",
        target_name=original_name,
        status="Running"
    )

    db.session.add(scan)
    db.session.commit()

    try:
        saved_path.write_bytes(content)

        scan_data = scan_dockerfile(
            saved_path,
            current_app.config["SCAN_RESULTS_FOLDER"]
        )

        findings = []

        for result in scan_data.get("Results", []) or []:

            # Dockerfile and container configuration findings
            for item in result.get("Misconfigurations", []) or []:

                severity = (
                    item.get("Severity") or "UNKNOWN"
                ).upper()

                finding = Finding(
                    scan_id=scan.id,
                    title=item.get("Title") or item.get("ID") or
                          "Configuration issue",
                    category="Misconfiguration",
                    severity=severity,
                    description=(
                        item.get("Message")
                        or item.get("Description")
                        or "Configuration weakness detected."
                    ),
                    vulnerability_id=item.get("ID"),
                    remediation=(
                        item.get("Resolution")
                        or "Review and correct the Dockerfile configuration."
                    )
                )

                db.session.add(finding)

                findings.append({
                    "id": item.get("ID"),
                    "title": finding.title,
                    "category": "Misconfiguration",
                    "severity": severity,
                    "description": finding.description,
                    "remediation": finding.remediation
                })

            # Secret findings: never store or return matched secret values
            for item in result.get("Secrets", []) or []:

                severity = (
                    item.get("Severity") or "UNKNOWN"
                ).upper()

                title = item.get("Title") or item.get("RuleID") or \
                        "Potential secret detected"

                finding = Finding(
                    scan_id=scan.id,
                    title=title,
                    category="Secret",
                    severity=severity,
                    description="Potential secret detected. Secret value withheld.",
                    vulnerability_id=item.get("RuleID"),
                    remediation=(
                        "Remove the secret, rotate the credential, "
                        "and use a secure secret-management mechanism."
                    )
                )

                db.session.add(finding)

                findings.append({
                    "id": item.get("RuleID"),
                    "title": title,
                    "category": "Secret",
                    "severity": severity,
                    "description": finding.description,
                    "remediation": finding.remediation
                })

        scan.total_findings = len(findings)
        scan.status = "Completed"
        scan.completed_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": "Dockerfile security assessment completed.",
            "scan_id": scan.id,
            "filename": original_name,
            "status": scan.status,
            "total_findings": len(findings),
            "findings": findings
        }), 200

    except DockerfileScannerError as error:
        db.session.rollback()

        scan.status = "Failed"
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()

        return jsonify({
            "error": str(error),
            "scan_id": scan.id,
            "status": "Failed"
        }), 500

    except Exception:
        db.session.rollback()

        scan.status = "Failed"
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()

        current_app.logger.exception("Dockerfile scan failed unexpectedly")

        return jsonify({
            "error": "An unexpected error occurred during Dockerfile scanning.",
            "scan_id": scan.id,
            "status": "Failed"
        }), 500

    finally:
        if saved_path.exists():
            saved_path.unlink()
