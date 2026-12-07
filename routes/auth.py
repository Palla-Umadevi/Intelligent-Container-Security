import re
from urllib.parse import urljoin, urlparse

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from database.models import db, User

auth_bp = Blueprint("auth", __name__)


def safe_next_url(target):
    if not target:
        return url_for("dashboard_page")
    ref = urlparse(urljoin(request.host_url, target))
    return target if ref.scheme in ("http", "https") and ref.netloc == request.host else url_for("dashboard_page")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard_page"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password_hash, password):
            session.clear()
            session["user_id"] = user.id
            session["user_name"] = user.full_name
            session["user_email"] = user.email
            session.permanent = True
            return redirect(safe_next_url(request.args.get("next") or request.form.get("next")))
        flash("Invalid email or password. Please try again.", "error")
    return render_template("login.html", signup=False)


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("user_id"):
        return redirect(url_for("dashboard_page"))
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(full_name) < 2 or len(full_name) > 120:
            flash("Enter your name (2–120 characters).", "error")
        elif not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            flash("Enter a valid email address.", "error")
        elif User.query.filter_by(email=email).first():
            flash("An account with this email already exists. Please log in.", "error")
        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
        elif password != confirm:
            flash("Passwords do not match.", "error")
        else:
            user = User(full_name=full_name, email=email,
                        password_hash=generate_password_hash(password))
            db.session.add(user)
            db.session.commit()
            session.clear()
            session["user_id"] = user.id
            session["user_name"] = user.full_name
            session["user_email"] = user.email
            session.permanent = True
            flash("Your account has been created successfully.", "success")
            return redirect(url_for("dashboard_page"))
    return render_template("signup.html", signup=True)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))
