
from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(30), nullable=False)
    target_name = db.Column(db.String(255), nullable=False)
    status = db.Column(db.String(30), default="Pending")
    started_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
    completed_at = db.Column(db.DateTime, nullable=True)
    total_findings = db.Column(db.Integer, default=0)

    findings = db.relationship(
        "Finding",
        backref="scan",
        lazy=True,
        cascade="all, delete-orphan"
    )


class Finding(db.Model):
    __tablename__ = "findings"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(
        db.Integer,
        db.ForeignKey("scans.id"),
        nullable=False
    )

    title = db.Column(db.String(500), nullable=False)
    category = db.Column(db.String(50))
    severity = db.Column(db.String(30))
    description = db.Column(db.Text)
    package_name = db.Column(db.String(255))
    installed_version = db.Column(db.String(100))
    fixed_version = db.Column(db.String(100))
    vulnerability_id = db.Column(db.String(100))
    risk_score = db.Column(db.Float)
    risk_level = db.Column(db.String(30))
    remediation = db.Column(db.Text)


class RiskAssessment(db.Model):
    __tablename__ = "risk_assessments"

    id = db.Column(db.Integer, primary_key=True)

    finding_id = db.Column(
        db.Integer,
        db.ForeignKey("findings.id"),
        nullable=False
    )

    risk_score = db.Column(db.Float, nullable=False)
    risk_level = db.Column(db.String(30), nullable=False)

    # Store the normalized input factors used in this assessment
    factors = db.Column(db.JSON, nullable=False)

    model_version = db.Column(db.String(20), nullable=False)

    assessed_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc)
    )
    deployment_context = db.Column(db.JSON, nullable=False)
    

class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(
        db.DateTime, default=lambda: datetime.now(timezone.utc)
    )
