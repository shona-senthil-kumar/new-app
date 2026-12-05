from datetime import date, datetime, timedelta
from functools import wraps
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from zoneinfo import ZoneInfo

import click
from flask import Flask, abort, g, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
DATABASE = Path(os.environ.get("APP_DATABASE", Path(app.instance_path) / "workspace.sqlite3"))
SECURE_COOKIES = os.environ.get("APP_SECURE_COOKIES", "1") != "0"
OWNER_USERNAME = os.environ.get("APP_OWNER_USERNAME", "").strip().lower()
LIFETIME = 8 * 60 * 60
DUMMY_HASH = generate_password_hash(secrets.token_urlsafe(32))


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_database(_error):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


@app.cli.command("init-db")
def init_database():
    """Initialize the application database."""
    DATABASE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    DATABASE.touch(mode=0o600, exist_ok=True)
    connection = db()
    connection.execute("BEGIN IMMEDIATE")
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        migrations = ("001_auth.sql", "002_username.sql", "003_projects.sql")
        for number, filename in enumerate(migrations, start=1):
            if number > version:
                migration = Path(app.root_path) / "migrations" / filename
                for statement in migration.read_text().split(";"):
                    if statement.strip():
                        connection.execute(statement)
                connection.execute(f"PRAGMA user_version = {number}")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    click.echo("Database initialized.")


@app.cli.command("create-admin")
@click.option("--username", prompt=True)
@click.password_option()
def create_admin(username, password):
    """Create an administrator account using a hidden password prompt."""
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,63}", username):
        raise click.ClickException("Use 3–64 letters, numbers, periods, underscores, or hyphens.")
    if OWNER_USERNAME and username != OWNER_USERNAME:
        raise click.ClickException("This deployment is restricted to its configured owner.")
    if not 10 <= len(password) <= 128:
        raise click.ClickException("Use a password between 10 and 128 characters.")
    password_hash = generate_password_hash(password)
    connection = db()
    try:
        with connection:
            cursor = connection.execute(
                "INSERT INTO accounts (username, password_hash, role) VALUES (?, ?, 'admin')",
                (username, password_hash),
            )
            connection.execute(
                "INSERT INTO audit_log (account_id, event) VALUES (?, 'admin_created')",
                (cursor.lastrowid,),
            )
    except sqlite3.IntegrityError as error:
        raise click.ClickException("An account already uses that username.") from error
    click.echo("Administrator created.")


@app.before_request
def protect_forms():
    if request.method == "POST":
        cookie = request.cookies.get("form_token", "")
        submitted = request.form.get("form_token", "")
        if not cookie or not hmac.compare_digest(cookie.encode(), submitted.encode()):
            abort(400, "This form has expired. Reload the page and try again.")


@app.after_request
def secure_response(response):
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return response


def page(template, **context):
    token = request.cookies.get("form_token") or secrets.token_urlsafe(32)
    response = app.make_response(render_template(template, form_token=token, **context))
    response.set_cookie("form_token", token, httponly=True, secure=SECURE_COOKIES, samesite="Lax")
    return response


def current_account():
    token = request.cookies.get("workspace_session")
    if not token:
        return None
    return db().execute(
        """SELECT accounts.id, accounts.username, accounts.role
           FROM sessions JOIN accounts ON accounts.id = sessions.account_id
           WHERE token_hash = ? AND expires_at > ? AND accounts.active = 1
             AND (? = '' OR accounts.username = ?)""",
        (digest(token), int(time.time()), OWNER_USERNAME, OWNER_USERNAME),
    ).fetchone()


@app.route("/")
def index():
    return redirect(url_for("dashboard" if current_account() else "sign_in"))


@app.route("/sign-in", methods=["GET", "POST"])
def sign_in():
    if current_account():
        return redirect(url_for("dashboard"))
    if request.method == "GET":
        return page("sign-in.html")

    username = request.form.get("username", "").strip().lower()[:254]
    password = request.form.get("password", "")
    connection = db()
    now = int(time.time())
    address = request.remote_addr or "unknown"
    with connection:
        connection.execute("DELETE FROM login_attempts WHERE expires_at <= ?", (now,))
        attempt = connection.execute(
            """INSERT INTO login_attempts VALUES (?, 1, ?)
               ON CONFLICT(address) DO UPDATE SET attempts = min(attempts + 1, 11)
               RETURNING attempts""",
            (address, now + 15 * 60),
        ).fetchone()[0]
    if attempt > 10:
        return page("sign-in.html", username=username, error="Too many attempts. Try again in 15 minutes."), 429

    account = connection.execute(
        """SELECT id, password_hash FROM accounts WHERE username = ? AND active = 1
           AND (? = '' OR username = ?)""",
        (username, OWNER_USERNAME, OWNER_USERNAME),
    ).fetchone()
    password_hash = account["password_hash"] if account else DUMMY_HASH
    if len(password) > 128 or not check_password_hash(password_hash, password) or not account:
        return page("sign-in.html", username=username, error="Check your username and password and try again."), 401

    token = secrets.token_urlsafe(32)
    with connection:
        connection.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        connection.execute("INSERT INTO sessions VALUES (?, ?, ?)", (digest(token), account["id"], now + LIFETIME))
        connection.execute("DELETE FROM login_attempts WHERE address = ?", (address,))
        connection.execute("INSERT INTO audit_log (account_id, event) VALUES (?, 'signed_in')", (account["id"],))
    response = redirect(url_for("dashboard"), code=303)
    response.set_cookie(
        "workspace_session", token, max_age=LIFETIME,
        secure=SECURE_COOKIES, httponly=True, samesite="Lax",
    )
    return response


@app.get("/workspace")
def workspace():
    return redirect(url_for("dashboard" if current_account() else "sign_in"))


def admin_required(view):
    @wraps(view)
    def protected(*args, **kwargs):
        g.account = current_account()
        if g.account is None:
            return redirect(url_for("sign_in"))
        if g.account["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return protected


@app.get("/dashboard")
@admin_required
def dashboard():
    account = g.account
    activity = db().execute(
        """SELECT event, created_at FROM audit_log WHERE account_id = ?
           ORDER BY id DESC LIMIT 5""",
        (account["id"],),
    ).fetchall()
    totals = dict.fromkeys(PROJECT_STATUSES, 0)
    for row in db().execute("SELECT status, COUNT(*) AS count FROM projects GROUP BY status"):
        totals[row["status"]] = row["count"]
    contract_total = db().execute("SELECT SUM(contract_paise) FROM projects").fetchone()[0]
    recent = db().execute(PROJECT_SELECT + " ORDER BY projects.id DESC LIMIT 5").fetchall()
    today = datetime.now(ZoneInfo("Asia/Kolkata")).date()
    deadlines = db().execute(
        PROJECT_SELECT + """ WHERE projects.status IN ('Planned', 'Active')
           AND expected_end_date BETWEEN ? AND ? ORDER BY expected_end_date, projects.id LIMIT 5""",
        (today.isoformat(), (today + timedelta(days=30)).isoformat()),
    ).fetchall()
    return page("workspace.html", account=account, activity=activity, totals=totals,
                recent=recent, deadlines=deadlines, contract_total=contract_total)


@app.post("/sign-out")
def sign_out():
    account = current_account()
    if account:
        connection = db()
        with connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?",
                (digest(request.cookies["workspace_session"]),),
            )
            connection.execute("INSERT INTO audit_log (account_id, event) VALUES (?, 'signed_out')", (account["id"],))
    response = redirect(url_for("sign_in"), code=303)
    response.delete_cookie("workspace_session", secure=SECURE_COOKIES, httponly=True, samesite="Lax")
    return response


PROJECT_TYPES = ("Architectural", "Structural", "Construction", "Interior", "Consultancy", "Other")
PROJECT_STATUSES = ("Planned", "Active", "On hold", "Completed")
PROJECT_SELECT = """SELECT projects.*, clients.name AS client_name, clients.email AS client_email,
                    clients.phone AS client_phone FROM projects JOIN clients ON clients.id = projects.client_id"""


@app.template_filter("project_code")
def project_code(project_id):
    return f"TREF-{project_id:05d}"


@app.template_filter("money")
def money(paise):
    if paise is None:
        return "—"
    rupees, remainder = divmod(paise, 100)
    return f"₹{rupees:,}.{remainder:02d}"


def record_form(fields):
    values = {field: request.form.get(field, "").strip() for field in fields}
    errors = {}
    for field, (label, limit, required) in fields.items():
        if required and not values[field]:
            errors[field] = f"Enter {label}."
        elif len(values[field]) > limit:
            errors[field] = f"Use at most {limit} characters."
    return values, errors


@app.get("/clients")
@admin_required
def clients():
    entries = db().execute("SELECT * FROM clients ORDER BY name, id").fetchall()
    return page("clients.html", account=g.account, clients=entries)


@app.route("/clients/new", methods=["GET", "POST"])
@app.route("/clients/<int:client_id>/edit", methods=["GET", "POST"])
@admin_required
def client_form(client_id=None):
    connection = db()
    values = {}
    errors = {}
    from_project = client_id is None and request.args.get("from") == "project"
    if client_id is not None:
        entry = connection.execute("SELECT * FROM clients WHERE id = ?", (client_id,)).fetchone()
        if entry is None:
            abort(404)
        values = dict(entry)
    if request.method == "POST":
        values, errors = record_form({
            "name": ("a client name", 120, True),
            "email": ("an email address", 254, False),
            "phone": ("a phone number", 40, False),
        })
        if values["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", values["email"]):
            errors["email"] = "Enter a valid email address."
        if values["phone"] and not re.fullmatch(r"[+0-9(). /-]*[0-9][+0-9(). /-]*", values["phone"]):
            errors["phone"] = "Enter a valid phone number."
        if not errors:
            fields = (values["name"], values["email"].lower(), values["phone"])
            try:
                with connection:
                    if client_id is None:
                        cursor = connection.execute("INSERT INTO clients (name, email, phone) VALUES (?, ?, ?)", fields)
                        client_id = cursor.lastrowid
                    else:
                        connection.execute("UPDATE clients SET name = ?, email = ?, phone = ? WHERE id = ?",
                                           (*fields, client_id))
            except sqlite3.IntegrityError as error:
                if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                    raise
                errors["name"] = "A client with these details already exists."
            else:
                destination = url_for("project_form", client=client_id) if from_project else url_for("clients")
                return redirect(destination, code=303)
    return page("client-form.html", account=g.account, values=values, errors=errors,
                editing=client_id is not None, from_project=from_project), 422 if errors else 200


@app.get("/projects")
@admin_required
def projects():
    query = request.args.get("q", "").strip()[:120]
    status = request.args.get("status", "")
    if status not in PROJECT_STATUSES:
        status = ""
    entries = db().execute(
        PROJECT_SELECT + """ WHERE (? = '' OR projects.status = ?)
        AND (instr(lower(projects.name), lower(?)) > 0 OR instr(lower(clients.name), lower(?)) > 0
          OR instr(lower(printf('TREF-%05d', projects.id)), lower(?)) > 0
          OR instr(lower(projects.location), lower(?)) > 0)
        ORDER BY projects.id DESC""",
        (status, status, query, query, query, query),
    ).fetchall()
    return page("projects.html", account=g.account, projects=entries, query=query,
                status=status, statuses=PROJECT_STATUSES)


def get_project(project_id):
    project = db().execute(PROJECT_SELECT + " WHERE projects.id = ?", (project_id,)).fetchone()
    if project is None:
        abort(404)
    return project


@app.get("/projects/<int:project_id>")
@admin_required
def project_detail(project_id):
    return page("project-detail.html", account=g.account, project=get_project(project_id))


def validate_project(values, errors, clients_by_id):
    if values["client_id"] not in clients_by_id:
        errors["client_id"] = "Select a registered client."
    if values["project_type"] not in PROJECT_TYPES:
        errors["project_type"] = "Select a project type."
    if values["status"] not in PROJECT_STATUSES:
        errors["status"] = "Select a project status."
    for field in ("start_date", "expected_end_date"):
        if values[field]:
            try:
                if date.fromisoformat(values[field]).isoformat() != values[field]:
                    raise ValueError
            except ValueError:
                errors[field] = "Enter a valid date."
    if (values["start_date"] and values["expected_end_date"]
            and values["start_date"] > values["expected_end_date"]):
        errors.setdefault("expected_end_date", "Choose a date on or after the start date.")
    amount = values["contract_amount"]
    if amount and not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,2})?", amount):
        errors["contract_amount"] = "Enter an amount with up to two decimal places."
    elif amount:
        rupees, _, fraction = amount.partition(".")
        return int(rupees) * 100 + int(fraction.ljust(2, "0"))
    return None


@app.route("/projects/new", methods=["GET", "POST"])
@app.route("/projects/<int:project_id>/edit", methods=["GET", "POST"])
@admin_required
def project_form(project_id=None):
    connection = db()
    clients_by_id = {str(client["id"]): client for client in connection.execute("SELECT * FROM clients ORDER BY name, id")}
    values = {"client_id": request.args.get("client", ""), "status": "Planned"}
    errors = {}
    if project_id is not None:
        values = dict(get_project(project_id))
        values["client_id"] = str(values["client_id"])
        paise = values["contract_paise"]
        if paise is not None:
            rupees, remainder = divmod(paise, 100)
            values["contract_amount"] = f"{rupees}.{remainder:02d}"
    if request.method == "POST":
        values, errors = record_form({
            "client_id": ("a client", 20, True), "name": ("a project name", 140, True),
            "location": ("a location", 180, True), "project_type": ("a project type", 32, True),
            "status": ("a status", 16, True), "scope": ("a scope", 2000, False),
            "start_date": ("a start date", 10, False), "expected_end_date": ("a completion date", 10, False),
            "contract_amount": ("a contract value", 15, False),
        })
        contract_paise = validate_project(values, errors, clients_by_id)
        if not errors:
            fields = (values["client_id"], values["name"], values["location"], values["project_type"],
                      values["status"], values["scope"], values["start_date"] or None,
                      values["expected_end_date"] or None, contract_paise)
            try:
                with connection:
                    if project_id is None:
                        cursor = connection.execute(
                            """INSERT INTO projects (client_id, name, location, project_type, status, scope,
                               start_date, expected_end_date, contract_paise) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            fields,
                        )
                        project_id = cursor.lastrowid
                    else:
                        connection.execute(
                            """UPDATE projects SET client_id = ?, name = ?, location = ?, project_type = ?,
                               status = ?, scope = ?, start_date = ?, expected_end_date = ?, contract_paise = ?
                               WHERE id = ?""",
                            (*fields, project_id),
                        )
            except sqlite3.IntegrityError as error:
                if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                    raise
                errors["name"] = "This client already has a project with this name and location."
            else:
                return redirect(url_for("project_detail", project_id=project_id), code=303)
    return page("project-form.html", account=g.account, values=values, errors=errors,
                clients=clients_by_id, types=PROJECT_TYPES, statuses=PROJECT_STATUSES,
                project_id=project_id), 422 if errors else 200
