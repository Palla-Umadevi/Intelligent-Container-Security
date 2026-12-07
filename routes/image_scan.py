
import re
from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, request

from database.models import db, Scan, Finding
from scanner.trivy_scanner import (
    scan_docker_image,
    TrivyScannerError
)

image_scan_bp = Blueprint("image_scan", __name__)

IMAGE_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$"
)


@image_scan_bp.route("/api/scan/image", methods=["POST"])
def scan_image():

    data = request.get_json(silent=True) or {}
    image_name = data.get("image", "")

    if not isinstance(image_name, str):
        return jsonify({"error": "Image name must be text."}), 400

    image_name = image_name.strip()

    if not IMAGE_NAME_PATTERN.fullmatch(image_name):
        return jsonify({
            "error": "Invalid Docker image name."
        }), 400

    scan = Scan(
        scan_type="Docker Image",
        target_name=image_name,
        status="Running"
    )

    db.session.add(scan)
    db.session.commit()

    try:
        scan_data = scan_docker_image(
            image_name,
            current_app.config["SCAN_RESULTS_FOLDER"]
        )

        findings = []

        for result in scan_data.get("Results", []) or []:
            for vulnerability in result.get("Vulnerabilities", []) or []:

                vulnerability_id = vulnerability.get("VulnerabilityID")
                package_name = vulnerability.get("PkgName", "Unknown")
                severity = (
                    vulnerability.get("Severity", "UNKNOWN").upper()
                )

                title = (
                    f"{vulnerability_id or 'Vulnerability'} "
                    f"in {package_name}"
                )

                finding = Finding(
                    scan_id=scan.id,
                    title=title,
                    category="Vulnerability",
                    severity=severity,
                    description=vulnerability.get("Description"),
                    package_name=package_name,
                    installed_version=vulnerability.get("InstalledVersion"),
                    fixed_version=vulnerability.get("FixedVersion"),
                    vulnerability_id=vulnerability_id
                )

                db.session.add(finding)

                findings.append({
                    "vulnerability_id": vulnerability_id,
                    "package": package_name,
                    "severity": severity,
                    "installed_version": vulnerability.get(
                        "InstalledVersion"
                    ),
                    "fixed_version": vulnerability.get("FixedVersion"),
                    "title": title,
                    "description": vulnerability.get("Description")
                })

        scan.total_findings = len(findings)
        scan.status = "Completed"
        scan.completed_at = datetime.now(timezone.utc)

        db.session.commit()

        return jsonify({
            "message": "Docker image scan completed successfully.",
            "scan_id": scan.id,
            "image": image_name,
            "status": scan.status,
            "total_vulnerabilities": len(findings),
            "findings": findings
        }), 200

    except TrivyScannerError as error:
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

        current_app.logger.exception("Unexpected image scan error")

        return jsonify({
            "error": "An unexpected error occurred during scanning.",
            "scan_id": scan.id,
            "status": "Failed"
        }), 500
