from contextlib import closing
from datetime import date, datetime, timedelta
from functools import wraps
import hashlib
import hmac
from io import BytesIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import re
import secrets
import sqlite3
import time
from zoneinfo import ZoneInfo

import click
from flask import Flask, abort, g, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash

from reports import COLUMN_LABELS, REPORTS, display_value, make_export, report_rows


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
DATABASE = Path(os.environ.get("APP_DATABASE", Path(app.instance_path) / "workspace.sqlite3"))
SECURE_COOKIES = os.environ.get("APP_SECURE_COOKIES", "1") != "0"
OWNER_USERNAME = os.environ.get("APP_OWNER_USERNAME", "").strip().lower()
LIFETIME = 8 * 60 * 60
MIGRATIONS = (
    "001_auth.sql", "002_username.sql", "003_projects.sql",
    "004_work.sql", "005_finance.sql", "006_documents.sql",
)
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
        for number, filename in enumerate(MIGRATIONS, start=1):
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
        if request.endpoint in ("document_upload", "document_revision"):
            request.max_content_length = MAX_DOCUMENT_SIZE + 64 * 1024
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
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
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


def account_home(account):
    if account is None:
        return "sign_in"
    return "dashboard" if account["role"] == "admin" else "my_tasks"


@app.route("/")
def index():
    return redirect(url_for(account_home(current_account())))


@app.route("/sign-in", methods=["GET", "POST"])
def sign_in():
    signed_in = current_account()
    if signed_in:
        return redirect(url_for(account_home(signed_in)))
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
        """SELECT id, password_hash, role FROM accounts WHERE username = ? AND active = 1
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
    response = redirect(url_for(account_home(account)), code=303)
    response.set_cookie(
        "workspace_session", token, max_age=LIFETIME,
        secure=SECURE_COOKIES, httponly=True, samesite="Lax",
    )
    return response


@app.get("/workspace")
def workspace():
    return redirect(url_for(account_home(current_account())))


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
    today = company_today()
    deadlines = db().execute(
        PROJECT_SELECT + """ WHERE projects.status IN ('Planned', 'Active')
           AND expected_end_date BETWEEN ? AND ? ORDER BY expected_end_date, projects.id LIMIT 5""",
        (today.isoformat(), (today + timedelta(days=30)).isoformat()),
    ).fetchall()
    work_counts = task_counts(today)
    due_tasks = db().execute(
        TASK_SELECT + """ WHERE tasks.status <> 'Completed' AND due_date <= ?
        ORDER BY due_date, tasks.id LIMIT 5""",
        ((today + timedelta(days=30)).isoformat(),),
    ).fetchall()
    employee_count = db().execute("SELECT COUNT(*) FROM employees").fetchone()[0]
    finances = finance_totals(db(), today)
    payment_deadlines = db().execute(
        """SELECT m.*, p.name AS project_name FROM milestone_balances m JOIN projects p ON p.id = m.project_id
           WHERE m.due > 0 AND m.due_on <= ? ORDER BY m.due_on, m.id LIMIT 5""",
        ((today + timedelta(days=30)).isoformat(),),
    ).fetchall()
    return page("workspace.html", account=account, activity=activity, totals=totals,
                recent=recent, deadlines=deadlines, contract_total=contract_total,
                work_counts=work_counts, due_tasks=due_tasks, employee_count=employee_count,
                finances=finances, payment_deadlines=payment_deadlines)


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
    rupees, remainder = divmod(abs(paise), 100)
    return f"{'-' if paise < 0 else ''}₹{rupees:,}.{remainder:02d}"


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
    project = get_project(project_id)
    tasks = db().execute(TASK_SELECT + " WHERE project_id = ? ORDER BY tasks.id", (project_id,)).fetchall()
    finances = db().execute("SELECT * FROM project_finance WHERE project_id = ?", (project_id,)).fetchone()
    return page("project-detail.html", account=g.account, project=project, tasks=tasks, finances=finances)


def validate_project(values, errors, clients_by_id):
    if values["client_id"] not in clients_by_id:
        errors["client_id"] = "Select a registered client."
    if values["project_type"] not in PROJECT_TYPES:
        errors["project_type"] = "Select a project type."
    if values["status"] not in PROJECT_STATUSES:
        errors["status"] = "Select a project status."
    for field in ("start_date", "expected_end_date"):
        validate_date(values, errors, field)
    if (values["start_date"] and values["expected_end_date"]
            and values["start_date"] > values["expected_end_date"]):
        errors.setdefault("expected_end_date", "Choose a date on or after the start date.")
    return parse_amount(values, errors, "contract_amount")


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


TASK_PRIORITIES = ("Low", "Medium", "High", "Urgent")
TASK_STATUSES = ("Not started", "In progress", "Under review", "Revision required", "Completed", "On hold")
EMPLOYEE_STATUSES = ("In progress", "Under review")
TASK_SELECT = """SELECT tasks.*, projects.name AS project_name FROM tasks
                 JOIN projects ON projects.id = tasks.project_id"""
ASSIGNED_TO = """EXISTS (SELECT 1 FROM task_assignments
                 JOIN employees ON employees.id = task_assignments.employee_id
                 WHERE task_assignments.task_id = tasks.id AND employees.account_id = ?)"""


def company_today():
    return datetime.now(ZoneInfo("Asia/Kolkata")).date()


def task_counts(today, account_id=None):
    predicate, params = ("", ()) if account_id is None else (" WHERE " + ASSIGNED_TO, (account_id,))
    return db().execute(
        """SELECT COUNT(*) FILTER (WHERE status <> 'Completed') AS pending,
                  COUNT(*) FILTER (WHERE status = 'Completed') AS completed,
                  COUNT(*) FILTER (WHERE status <> 'Completed' AND due_date < ?) AS overdue,
                  COUNT(*) FILTER (WHERE status <> 'Completed' AND due_date = ?) AS due_today
           FROM tasks""" + predicate,
        (today.isoformat(), today.isoformat(), *params),
    ).fetchone()


@app.get("/employees")
@admin_required
def employees():
    rows = db().execute(
        """SELECT employees.*, accounts.username FROM employees
           LEFT JOIN accounts ON accounts.id = employees.account_id ORDER BY name, employees.id"""
    ).fetchall()
    return page("employees.html", account=g.account, employees=rows)


def validate_date(values, errors, field):
    if values[field]:
        try:
            if date.fromisoformat(values[field]).isoformat() != values[field]:
                raise ValueError
        except ValueError:
            errors[field] = "Enter a valid date."


@app.route("/employees/new", methods=["GET", "POST"])
@app.route("/employees/<int:employee_id>/edit", methods=["GET", "POST"])
@admin_required
def employee_form(employee_id=None):
    connection = db()
    values, errors = {}, {}
    if employee_id is not None:
        row = connection.execute("SELECT * FROM employees WHERE id = ?", (employee_id,)).fetchone()
        if row is None:
            abort(404)
        values = dict(row)
    if request.method == "POST":
        values, errors = record_form({
            "name": ("a name", 120, True), "email": ("an email address", 254, True),
            "designation": ("a designation", 100, True), "department": ("a department", 100, False),
            "phone": ("a phone number", 40, False), "joined_on": ("a joining date", 10, False),
            "skills": ("skills", 1000, False),
        })
        if values["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", values["email"]):
            errors["email"] = "Enter a valid email address."
        validate_date(values, errors, "joined_on")
        if not errors:
            fields = (values["name"], values["email"].lower(), values["designation"], values["department"],
                      values["phone"], values["joined_on"] or None, values["skills"])
            try:
                with connection:
                    if employee_id is None:
                        connection.execute(
                            """INSERT INTO employees (name, email, designation, department, phone, joined_on, skills)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""", fields,
                        )
                    else:
                        connection.execute(
                            """UPDATE employees SET name = ?, email = ?, designation = ?, department = ?,
                               phone = ?, joined_on = ?, skills = ? WHERE id = ?""", (*fields, employee_id),
                        )
            except sqlite3.IntegrityError as error:
                if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                    raise
                errors["email"] = "An employee already uses this email."
            else:
                return redirect(url_for("employees"), code=303)
    return page("employee-form.html", account=g.account, employee_id=employee_id,
                values=values, errors=errors), 422 if errors else 200


@app.cli.command("create-employee-login")
@click.argument("employee_id", type=int)
@click.option("--username", prompt=True)
@click.password_option()
def create_employee_login(employee_id, username, password):
    """Link a new sign-in account to an existing employee profile."""
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,63}", username):
        raise click.ClickException("Use 3–64 letters, numbers, periods, underscores, or hyphens.")
    if not 10 <= len(password) <= 128:
        raise click.ClickException("Use a password between 10 and 128 characters.")
    password_hash = generate_password_hash(password)
    connection = db()
    try:
        with connection:
            connection.execute("BEGIN IMMEDIATE")
            employee = connection.execute("SELECT account_id FROM employees WHERE id = ?", (employee_id,)).fetchone()
            if employee is None or employee["account_id"] is not None:
                raise click.ClickException("Select an existing employee profile without a linked login.")
            account_id = connection.execute(
                "INSERT INTO accounts (username, password_hash, role) VALUES (?, ?, 'employee')",
                (username, password_hash),
            ).lastrowid
            connection.execute("UPDATE employees SET account_id = ? WHERE id = ?", (account_id, employee_id))
    except sqlite3.IntegrityError as error:
        if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
            raise
        raise click.ClickException("An account already uses that username.") from error
    click.echo("Employee login linked.")


def task_is_assigned(connection, task_id, account_id):
    return connection.execute(
        "SELECT 1 FROM tasks WHERE id = ? AND " + ASSIGNED_TO, (task_id, account_id),
    ).fetchone() is not None


def get_task(task_id):
    task = db().execute(TASK_SELECT + " WHERE tasks.id = ?", (task_id,)).fetchone()
    if task is None:
        abort(404)
    return task


def task_assignees(task_id):
    return db().execute(
        """SELECT employees.id, employees.name FROM employees JOIN task_assignments
           ON task_assignments.employee_id = employees.id WHERE task_id = ? ORDER BY name, employees.id""",
        (task_id,),
    ).fetchall()


def write_task_history(connection, task_id, account_id, event, status, progress, note):
    connection.execute(
        """INSERT INTO task_history (task_id, actor_id, event, status, progress, note)
           VALUES (?, ?, ?, ?, ?, ?)""", (task_id, account_id, event, status, progress, note),
    )


def validate_progress(values, errors, statuses):
    if values["status"] not in statuses:
        errors["status"] = "Select an available status."
    if not re.fullmatch(r"[0-9]{1,3}", values["progress"]) or int(values["progress"]) > 100:
        errors["progress"] = "Enter a whole percentage from 0 to 100."
        return 0
    progress = int(values["progress"])
    if values["status"] == "Completed" and progress != 100:
        errors["progress"] = "A completed task must be at 100%."
    return progress


@app.route("/projects/<int:project_id>/tasks/new", methods=["GET", "POST"])
@app.route("/tasks/<int:task_id>/edit", methods=["GET", "POST"])
@admin_required
def task_form(project_id=None, task_id=None):
    connection = db()
    staff = {str(row["id"]): row["name"] for row in connection.execute("SELECT id, name FROM employees ORDER BY name, id")}
    values = {"status": "Not started", "priority": "Medium", "progress": "0"}
    errors, selected = {}, []
    task = get_task(task_id) if task_id is not None else None
    if task is not None:
        project_id = task["project_id"]
        parent_id = task["parent_id"]
        values = dict(task)
        selected = [str(row["id"]) for row in task_assignees(task_id)]
    else:
        parent_id = request.args.get("parent", type=int)
    project = get_project(project_id)
    parent = get_task(parent_id) if parent_id is not None else None
    if parent is not None and parent["project_id"] != project_id:
        abort(404)
    if request.method == "POST":
        values, errors = record_form({
            "title": ("a task title", 140, True), "description": ("a description", 2000, False),
            "start_date": ("a start date", 10, False), "due_date": ("a deadline", 10, False),
            "priority": ("a priority", 12, True), "status": ("a status", 20, True),
            "progress": ("progress", 3, True), "note": ("a note", 1000, False),
        })
        selected = list(dict.fromkeys(request.form.getlist("assignee")))
        if set(selected) - staff.keys():
            errors["assignee"] = "Select registered employees."
        if values["priority"] not in TASK_PRIORITIES:
            errors["priority"] = "Select a priority."
        for field in ("start_date", "due_date"):
            validate_date(values, errors, field)
        if values["due_date"] and values["start_date"] > values["due_date"]:
            errors.setdefault("due_date", "Choose a deadline on or after the start date.")
        progress = validate_progress(values, errors, TASK_STATUSES)
        if not errors:
            fields = (values["title"], values["description"], values["start_date"] or None,
                      values["due_date"] or None, values["priority"], values["status"], progress)
            event = "Task created" if task is None else "Task updated"
            with connection:
                if task is None:
                    task_id = connection.execute(
                        """INSERT INTO tasks (project_id, parent_id, title, description, start_date, due_date,
                           priority, status, progress) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (project_id, parent_id, *fields),
                    ).lastrowid
                else:
                    connection.execute(
                        """UPDATE tasks SET title = ?, description = ?, start_date = ?, due_date = ?,
                           priority = ?, status = ?, progress = ? WHERE id = ?""", (*fields, task_id),
                    )
                connection.execute("DELETE FROM task_assignments WHERE task_id = ?", (task_id,))
                connection.executemany("INSERT INTO task_assignments VALUES (?, ?)", [(task_id, key) for key in selected])
                assignment_note = "Assigned to " + ", ".join(staff[key] for key in selected) if selected else "Unassigned"
                note = "\n".join(filter(None, (values["note"], assignment_note)))
                write_task_history(connection, task_id, g.account["id"], event, values["status"], progress, note)
            return redirect(url_for("task_detail", task_id=task_id), code=303)
    return page("task-form.html", account=g.account, project=project, parent=parent, task=task,
                values=values, errors=errors, staff=staff, selected=selected,
                priorities=TASK_PRIORITIES, statuses=TASK_STATUSES), 422 if errors else 200


@app.get("/my-tasks")
def my_tasks():
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    if account["role"] == "admin":
        return redirect(url_for("dashboard"))
    entries = db().execute(
        TASK_SELECT + " WHERE " + ASSIGNED_TO + " ORDER BY due_date IS NULL, due_date, tasks.id",
        (account["id"],),
    ).fetchall()
    today = company_today()
    return page("my-tasks.html", account=account, tasks=entries, today=today.isoformat(),
                counts=task_counts(today, account["id"]))


@app.route("/tasks/<int:task_id>", methods=["GET", "POST"])
def task_detail(task_id):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    task = get_task(task_id)
    is_admin = account["role"] == "admin"

    def can_access():
        return is_admin or task_is_assigned(connection, task_id, account["id"])

    if not can_access():
        abort(404)
    values, errors = dict(task), {}
    if request.method == "POST":
        values, errors = record_form({
            "status": ("a status", 20, True), "progress": ("progress", 3, True), "note": ("a note", 1000, is_admin),
        })
        statuses = (task["status"],) if is_admin else EMPLOYEE_STATUSES
        progress = validate_progress(values, errors, statuses)
        if is_admin and progress != task["progress"]:
            errors["progress"] = "Use Edit task to change progress."
        if not errors:
            with connection:
                connection.execute("BEGIN IMMEDIATE")
                if not can_access():
                    abort(404)
                current = get_task(task_id)
                if is_admin:
                    write_task_history(connection, task_id, account["id"], "Review note",
                                       current["status"], current["progress"], values["note"])
                else:
                    if current["status"] in ("Completed", "On hold"):
                        abort(409, "This task is closed for employee updates.")
                    connection.execute("UPDATE tasks SET status = ?, progress = ? WHERE id = ?",
                                       (values["status"], progress, task_id))
                    write_task_history(connection, task_id, account["id"], "Progress updated",
                                       values["status"], progress, values["note"])
            return redirect(url_for("task_detail", task_id=task_id), code=303)
    history = connection.execute(
        """SELECT task_history.*, accounts.username FROM task_history LEFT JOIN accounts ON accounts.id = actor_id
           WHERE task_id = ? ORDER BY task_history.id DESC""", (task_id,),
    ).fetchall()
    subtasks = connection.execute(TASK_SELECT + " WHERE parent_id = ? ORDER BY tasks.id", (task_id,)).fetchall() if is_admin else []
    return page("task-detail.html", account=account, task=task, history=history, subtasks=subtasks,
                assignees=task_assignees(task_id) if is_admin else [], values=values, errors=errors,
                employee_statuses=EMPLOYEE_STATUSES, today=company_today().isoformat()), 422 if errors else 200


MODES = ("UPI", "Bank transfer", "Cash", "Cheque", "Card", "Other")
EXPENSE_CATEGORIES = (
    "Employee payments", "Consultants", "Contractors", "Travel", "Materials",
    "Software", "Office expenses", "Miscellaneous",
)
MILESTONE_KINDS = ("Advance", "Milestone")
FINANCE_RECORDS = {
    "milestone": ("payment_milestones", "Payment milestone", "due_on", ("label", "kind")),
    "payment": ("payments", "Payment received", "received_on", ("milestone_id", "mode", "reference", "upi_id")),
    "expense": ("expenses", "Expense", "spent_on", ("category", "description", "payee", "mode", "reference")),
}
FINANCE_FIELDS = {
    "label": ("a label", 120, True), "kind": ("a milestone type", 16, True),
    "category": ("a category", 32, True), "description": ("a description", 1000, True),
    "payee": ("a payee", 120, True), "mode": ("a payment mode", 20, True),
    "reference": ("a reference", 120, False), "upi_id": ("a UPI ID", 100, False),
    "milestone_id": ("a milestone", 20, False),
}


def parse_amount(values, errors, field, positive=False):
    amount = values[field]
    if not amount:
        return None
    if not re.fullmatch(r"[0-9]{1,12}(\.[0-9]{1,2})?", amount):
        errors[field] = "Enter an amount with up to two decimal places."
        return None
    rupees, _, fraction = amount.partition(".")
    paise = int(rupees) * 100 + int(fraction.ljust(2, "0"))
    if positive and paise == 0:
        errors[field] = "Enter an amount greater than zero."
    return paise


def finance_totals(connection, today):
    return connection.execute(
        """SELECT
             (SELECT COALESCE(SUM(amount_paise), 0) FROM payments) AS received,
             (SELECT COALESCE(SUM(amount_paise), 0) FROM expenses) AS spent,
             (SELECT COALESCE(SUM(MAX(0, balance)), 0) FROM project_finance) AS outstanding,
             (SELECT COALESCE(SUM(due), 0) FROM milestone_balances WHERE due_on < ?) AS overdue""",
        (today.isoformat(),),
    ).fetchone()


@app.get("/finance")
@admin_required
def finance():
    connection = db()
    clients = connection.execute("SELECT id, name FROM clients ORDER BY name, id").fetchall()
    available_projects = connection.execute("SELECT id, name FROM projects ORDER BY name, id").fetchall()
    project_id = request.args.get("project", type=int)
    client_id = request.args.get("client", type=int)
    project = get_project(project_id) if project_id is not None else None
    today = company_today()
    filters = (project_id, project_id, client_id, client_id)
    predicate = """ WHERE (? IS NULL OR p.id = ?) AND (? IS NULL OR p.client_id = ?)"""
    milestones = connection.execute(
        """SELECT m.*, p.name AS project_name FROM milestone_balances m JOIN projects p ON p.id = m.project_id"""
        + predicate + " ORDER BY m.due_on, m.id", filters,
    ).fetchall()
    payments = connection.execute(
        """SELECT r.*, p.name AS project_name, c.name AS client_name, m.label AS milestone_label
           FROM payments r JOIN projects p ON p.id = r.project_id JOIN clients c ON c.id = p.client_id
           LEFT JOIN payment_milestones m ON m.id = r.milestone_id"""
        + predicate + " ORDER BY r.received_on DESC, r.id DESC", filters,
    ).fetchall()
    expenses = connection.execute(
        """SELECT e.*, p.name AS project_name FROM expenses e LEFT JOIN projects p ON p.id = e.project_id"""
        + predicate + " ORDER BY e.spent_on DESC, e.id DESC", filters,
    ).fetchall()
    return page("finance.html", account=g.account, projects=available_projects, clients=clients,
                project=project, project_id=project_id, client_id=client_id, today=today.isoformat(),
                milestones=milestones, payments=payments, expenses=expenses, totals=finance_totals(connection, today))


@app.route("/finance/<kind>/new", methods=["GET", "POST"])
@app.route("/finance/<kind>/<int:entry_id>/edit", methods=["GET", "POST"])
@admin_required
def finance_form(kind, entry_id=None):
    if kind not in FINANCE_RECORDS:
        abort(404)
    table, heading, date_field, extra_fields = FINANCE_RECORDS[kind]
    connection = db()
    projects_by_id = {str(row["id"]): row["name"] for row in connection.execute(
        "SELECT id, name FROM projects ORDER BY name, id"
    )}
    milestones = {str(row["id"]): row for row in connection.execute(
        "SELECT m.*, p.name AS project_name FROM payment_milestones m JOIN projects p ON p.id = m.project_id ORDER BY p.name, m.due_on, m.id"
    )} if kind == "payment" else {}
    project_arg = request.args.get("project", type=int)
    values = {"project_id": str(project_arg) if project_arg is not None else "",
              date_field: company_today().isoformat(), "milestone_id": request.args.get("milestone", "")}
    errors = {}
    if entry_id is not None:
        entry = connection.execute(f"SELECT * FROM {table} WHERE id = ?", (entry_id,)).fetchone()
        if entry is None:
            abort(404)
        values = dict(entry)
        for field in ("project_id", "milestone_id"):
            values[field] = str(values[field]) if values.get(field) is not None else ""
        rupees, paise = divmod(values["amount_paise"], 100)
        values["amount"] = f"{rupees}.{paise:02d}"
    if request.method == "POST":
        previous_project = values["project_id"]
        fields = {field: FINANCE_FIELDS[field] for field in extra_fields}
        values, errors = record_form(fields | {
            "project_id": ("a project", 20, entry_id is None and kind != "expense"),
            "amount": ("an amount", 15, True), date_field: ("a date", 10, True),
        })
        if entry_id is not None:
            values["project_id"] = previous_project
        project_key = values["project_id"]
        if (project_key or kind != "expense") and project_key not in projects_by_id:
            errors["project_id"] = "Select an existing project."
        validate_date(values, errors, date_field)
        if kind != "milestone" and values[date_field] > company_today().isoformat():
            errors[date_field] = "Enter a date on or before today."
        amount = parse_amount(values, errors, "amount", positive=True)
        if "mode" in values and values["mode"] not in MODES:
            errors["mode"] = "Select a payment mode."
        if kind == "expense" and values["category"] not in EXPENSE_CATEGORIES:
            errors["category"] = "Select an expense category."
        if kind == "milestone" and values["kind"] not in MILESTONE_KINDS:
            errors["kind"] = "Select a milestone type."
        if kind == "payment":
            milestone_key = values["milestone_id"]
            if milestone_key and (milestone_key not in milestones or str(milestones[milestone_key]["project_id"]) != project_key):
                errors["milestone_id"] = "Select a milestone for this project."
            if values["upi_id"] and (values["mode"] != "UPI" or not re.fullmatch(r"[\w.-]+@[\w.-]+", values["upi_id"])):
                errors["upi_id"] = "Enter a valid UPI ID for a UPI payment."
        if not errors:
            columns = ("project_id", "amount_paise", date_field, *extra_fields)
            data = (project_key or None, amount, values[date_field],
                    *((values[field] or None) if field == "milestone_id" else values[field] for field in extra_fields))
            try:
                with connection:
                    if entry_id is None:
                        placeholders = ", ".join("?" for _ in columns)
                        connection.execute(f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})", data)
                    else:
                        assignments = ", ".join(f"{field} = ?" for field in columns)
                        connection.execute(f"UPDATE {table} SET {assignments} WHERE id = ?", (*data, entry_id))
                    connection.execute("INSERT INTO audit_log (account_id, event) VALUES (?, ?)",
                                       (g.account["id"], f"{heading} {'updated' if entry_id else 'recorded'}"))
            except sqlite3.IntegrityError as error:
                if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                    raise
                if kind == "milestone":
                    errors["label"] = "A milestone with this label already exists for the project."
                else:
                    errors["reference"] = "A record already uses this reference and payment mode."
            else:
                return redirect(url_for("finance", project=project_key or None, _anchor=f"{table}"), code=303)
    return page("finance-form.html", account=g.account, kind=kind, heading=heading, entry_id=entry_id,
                values=values, errors=errors, projects=projects_by_id, milestones=milestones,
                date_field=date_field, modes=MODES, categories=EXPENSE_CATEGORIES, milestone_kinds=MILESTONE_KINDS), 422 if errors else 200


MAX_DOCUMENT_SIZE = 10 * 1024 * 1024
PROJECT_DOCUMENT_TYPES = (
    "Architectural drawing", "Structural drawing", "BOQ or estimate", "Quotation",
    "Agreement", "Invoice", "Payment receipt", "Site photo", "Approval", "Other",
)
DOCUMENT_TYPES = {
    "project": PROJECT_DOCUMENT_TYPES,
    "task": ("Reference drawing", "Deliverable", "Other"),
    "payment": ("Payment receipt", "UPI QR"),
    "expense": ("Invoice", "Expense receipt"),
}
DOCUMENT_TARGETS = {
    "task": ("tasks", "title"),
    "payment": ("payments", "received_on"),
    "expense": ("expenses", "description"),
}
IMAGE_TYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}
PREVIEW_TYPES = (*IMAGE_TYPES.values(), "application/pdf")
DOWNLOAD_EXTENSIONS = (".dwg", ".dxf", ".docx", ".xlsx", ".csv")


def document_target(connection, kind, target_id, account):
    if kind not in DOCUMENT_TYPES or (account["role"] != "admin" and kind != "task"):
        abort(404)
    if kind == "project":
        project = get_project(target_id)
        return {"project_id": target_id, "label": project["name"]}
    table, label = DOCUMENT_TARGETS[kind]
    row = connection.execute(f"SELECT * FROM {table} WHERE id = ?", (target_id,)).fetchone()
    if row is None or (kind == "task" and account["role"] != "admin"
                       and not task_is_assigned(connection, target_id, account["id"])):
        abort(404)
    return {"project_id": row["project_id"], "label": row[label]}


def document_categories(kind, account):
    return ("Deliverable",) if account["role"] != "admin" else DOCUMENT_TYPES[kind]


def document_scope(doc):
    for kind in ("task", "payment", "expense"):
        if doc[f"{kind}_id"] is not None:
            return kind, doc[f"{kind}_id"]
    return "project", doc["project_id"]


def get_document(connection, doc_id, account):
    doc = connection.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if doc is None:
        abort(404)
    if account["role"] != "admin" and (doc["task_id"] is None
            or not task_is_assigned(connection, doc["task_id"], account["id"])):
        abort(404)
    return doc


def may_revise(doc, account):
    return account["role"] == "admin" or (doc["created_by"] == account["id"] and doc["category"] == "Deliverable")


def valid_document_file(category, upload, errors):
    if upload is None or not upload.filename:
        errors["file"] = "Choose a file to upload."
        return None
    name = secure_filename(upload.filename)
    extension = Path(name).suffix.lower()
    content = upload.stream.read(MAX_DOCUMENT_SIZE + 1)
    if not 0 < len(content) <= MAX_DOCUMENT_SIZE:
        errors["file"] = "Choose a nonempty file no larger than 10 MB."
        return None
    signatures = {
        ".png": content.startswith(b"\x89PNG\r\n\x1a\n"),
        ".jpg": content.startswith(b"\xff\xd8\xff"),
        ".jpeg": content.startswith(b"\xff\xd8\xff"),
        ".webp": content.startswith(b"RIFF") and content[8:12] == b"WEBP",
        ".pdf": content.startswith(b"%PDF-"),
    }
    mime_type = IMAGE_TYPES.get(extension, "application/pdf" if extension == ".pdf" else "application/octet-stream")
    if category == "UPI QR" and extension not in IMAGE_TYPES:
        errors["file"] = "Upload a PNG, JPEG, or WebP image for a UPI QR."
    elif extension in signatures and not signatures[extension]:
        errors["file"] = "The file contents do not match the selected file type."
    elif extension not in signatures and (extension not in DOWNLOAD_EXTENSIONS
            or category in (*DOCUMENT_TYPES["payment"], *DOCUMENT_TYPES["expense"])):
        errors["file"] = "Select a supported file type for this category."
    if errors.get("file"):
        return None
    return name[-180:], mime_type, content


@app.get("/documents")
@app.get("/documents/<kind>/<int:target_id>")
def documents(kind=None, target_id=None):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    target = document_target(connection, kind, target_id, account) if kind else None
    if target is None and account["role"] != "admin":
        abort(403)
    selected_project = request.args.get("project", type=int)
    if target is None and selected_project is not None:
        return redirect(url_for("documents", kind="project", target_id=selected_project))
    categories = DOCUMENT_TYPES[kind] if kind else sorted({label for labels in DOCUMENT_TYPES.values() for label in labels})
    category = request.args.get("category", "")
    category = category if category in categories else ""
    predicate, params = "", ()
    if kind:
        predicate = f" AND d.{kind}_id = ?"
        params = (target_id,)
    rows = connection.execute(
        """SELECT d.*, p.name AS project_name,
                  (SELECT MAX(revision) FROM document_revisions WHERE document_id = d.id) AS latest_revision
           FROM documents d LEFT JOIN projects p ON p.id = d.project_id
           WHERE (? = '' OR d.category = ?)""" + predicate + " ORDER BY d.id DESC",
        (category, category, *params),
    ).fetchall()
    projects = connection.execute("SELECT id, name FROM projects ORDER BY name, id").fetchall() if not kind else []
    return page("documents.html", account=account, documents=rows, projects=projects,
                categories=categories, category=category, target=target, kind=kind, target_id=target_id)


@app.route("/documents/<kind>/<int:target_id>/upload", methods=["GET", "POST"])
def document_upload(kind, target_id):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    target = document_target(connection, kind, target_id, account)
    return upload_revision(connection, account, kind, target_id, target)


@app.route("/documents/<int:doc_id>/revisions/new", methods=["GET", "POST"])
def document_revision(doc_id):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    doc = get_document(connection, doc_id, account)
    if not may_revise(doc, account):
        abort(403)
    kind, target_id = document_scope(doc)
    target = document_target(connection, kind, target_id, account)
    return upload_revision(connection, account, kind, target_id, target, doc)


def upload_revision(connection, account, kind, target_id, target, doc=None):
    categories = document_categories(kind, account)
    values, errors = {}, {}
    if request.method == "POST":
        fields = {"note": ("a revision note", 1000, False)}
        if doc is None:
            fields |= {"title": ("a title", 140, True), "category": ("a category", 80, True)}
        values, errors = record_form(fields)
        category = doc["category"] if doc else values["category"]
        if category not in categories:
            errors["category"] = "Select a category."
        upload = valid_document_file(category, request.files.get("file"), errors)
        if not errors:
            name, mime_type, content = upload
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    # Recheck task assignment after taking the write lock.
                    document_target(connection, kind, target_id, account)
                    if doc is None:
                        context_ids = tuple(target_id if kind == key else None for key in ("task", "payment", "expense"))
                        doc_id = connection.execute(
                            """INSERT INTO documents (project_id, task_id, payment_id, expense_id, title, category, created_by)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (target["project_id"], *context_ids, values["title"], category, account["id"]),
                        ).lastrowid
                    else:
                        doc_id = doc["id"]
                    connection.execute(
                        """INSERT INTO document_revisions
                           (document_id, revision, filename, mime_type, sha256, content, note, uploaded_by)
                           SELECT ?, COALESCE(MAX(revision), 0) + 1, ?, ?, ?, ?, ?, ?
                           FROM document_revisions WHERE document_id = ?""",
                        (doc_id, name, mime_type, hashlib.sha256(content).hexdigest(), content, values["note"],
                         account["id"], doc_id),
                    )
                    connection.execute("INSERT INTO audit_log (account_id, event) VALUES (?, 'Document revision uploaded')",
                                       (account["id"],))
            except sqlite3.IntegrityError as error:
                if error.sqlite_errorname != "SQLITE_CONSTRAINT_UNIQUE":
                    raise
                if doc is None:
                    errors["title"] = "This category already has a document with that title. Open it to add a revision."
                else:
                    errors["file"] = "This file already exists in the revision history."
            else:
                return redirect(url_for("document_detail", doc_id=doc_id), code=303)
    return page("document-upload.html", account=account, kind=kind, target_id=target_id, target=target,
                categories=categories, doc=doc, values=values, errors=errors), 422 if errors else 200


@app.get("/documents/<int:doc_id>")
def document_detail(doc_id):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    doc = get_document(connection, doc_id, account)
    kind, target_id = document_scope(doc)
    target = document_target(connection, kind, target_id, account)
    revisions = connection.execute(
        """SELECT r.revision, r.filename, r.mime_type, r.note, r.uploaded_at, length(r.content) AS size,
                  a.username FROM document_revisions r LEFT JOIN accounts a ON a.id = r.uploaded_by
           WHERE r.document_id = ? ORDER BY r.revision DESC""",
        (doc_id,),
    ).fetchall()
    return page("document-detail.html", account=account, doc=doc, kind=kind, target_id=target_id,
                target=target, revisions=revisions, can_revise=may_revise(doc, account), preview_types=PREVIEW_TYPES)


@app.get("/documents/<int:doc_id>/revisions/<int:revision>/file")
def document_file(doc_id, revision):
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    get_document(connection, doc_id, account)
    entry = connection.execute(
        "SELECT filename, mime_type, content FROM document_revisions WHERE document_id = ? AND revision = ?",
        (doc_id, revision),
    ).fetchone()
    if entry is None:
        abort(404)
    preview = request.args.get("preview") == "1" and entry["mime_type"] in PREVIEW_TYPES
    response = send_file(BytesIO(entry["content"]), mimetype=entry["mime_type"] if preview else "application/octet-stream",
                         download_name=entry["filename"], as_attachment=not preview, conditional=False)
    response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'; frame-ancestors 'none'"
    return response


@app.get("/search")
def search():
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    query = request.args.get("q", "").strip()[:120]
    results = []
    if query:
        connection = db()
        task_filter = " AND " + ASSIGNED_TO.replace("?", ":owner") if account["role"] != "admin" else ""
        params = {"query": query, "owner": account["id"]}
        tasks = connection.execute(
            TASK_SELECT + """ WHERE (instr(lower(title), lower(:query)) > 0
               OR instr(lower(printf('TASK-%05d', tasks.id)), lower(:query)) > 0
               OR instr(lower(projects.name), lower(:query)) > 0)""" + task_filter + " ORDER BY tasks.id DESC LIMIT 25",
            params,
        ).fetchall()
        results.extend(("Task", task["title"], task["project_name"], url_for("task_detail", task_id=task["id"])) for task in tasks)
        if account["role"] == "admin":
            projects = connection.execute(
                PROJECT_SELECT + """ WHERE instr(lower(projects.name), lower(:query)) > 0
                   OR instr(lower(clients.name), lower(:query)) > 0
                   OR instr(lower(printf('TREF-%05d', projects.id)), lower(:query)) > 0
                   ORDER BY projects.id DESC LIMIT 25""", params,
            ).fetchall()
            results.extend(("Project", item["name"], item["client_name"], url_for("project_detail", project_id=item["id"]))
                           for item in projects)
            employees = connection.execute(
                """SELECT id, name, designation FROM employees WHERE instr(lower(name), lower(:query)) > 0
                   OR instr(lower(printf('EMP-%05d', id)), lower(:query)) > 0 ORDER BY name LIMIT 25""", params,
            ).fetchall()
            results.extend(("Employee", item["name"], item["designation"], url_for("employee_form", employee_id=item["id"]))
                           for item in employees)
            clients = connection.execute(
                "SELECT id, name FROM clients WHERE instr(lower(name), lower(:query)) > 0 ORDER BY name LIMIT 25", params,
            ).fetchall()
            results.extend(("Client", item["name"], "", url_for("client_form", client_id=item["id"])) for item in clients)
            for table, kind, label in (("payments", "payment", "Payment"), ("expenses", "expense", "Expense")):
                records = connection.execute(
                    f"""SELECT id, reference, mode FROM {table}
                        WHERE instr(lower(reference), lower(:query)) > 0
                        OR instr(lower(mode), lower(:query)) > 0"""
                    + (" OR instr(lower(upi_id), lower(:query)) > 0" if kind == "payment"
                       else " OR instr(lower(description), lower(:query)) > 0")
                    + " ORDER BY id DESC LIMIT 25", params,
                ).fetchall()
                results.extend((label, item["reference"] or f"{label} #{item['id']}", item["mode"],
                                url_for("finance_form", kind=kind, entry_id=item["id"])) for item in records)
        document_filter = (
            " AND EXISTS (SELECT 1 FROM tasks WHERE tasks.id = documents.task_id AND "
            + ASSIGNED_TO.replace("?", ":owner") + ")" if account["role"] != "admin" else ""
        )
        matches = connection.execute(
            """SELECT id, title, category FROM documents WHERE instr(lower(title), lower(:query)) > 0"""
            + document_filter + " ORDER BY id DESC LIMIT 25", params,
        ).fetchall()
        results.extend(("Document", item["title"], item["category"], url_for("document_detail", doc_id=item["id"]))
                       for item in matches)
    return page("search.html", account=account, query=query, results=results)


@app.get("/reminders")
def reminders():
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    connection = db()
    today = company_today()
    end = (today + timedelta(days=30)).isoformat()
    admin = account["role"] == "admin"
    task_filter, params = ("", ()) if admin else (" AND " + ASSIGNED_TO, (account["id"],))
    tasks = connection.execute(
        TASK_SELECT + " WHERE tasks.status <> 'Completed' AND due_date <= ?" + task_filter
        + " ORDER BY due_date, tasks.id", (end, *params),
    ).fetchall()
    projects, milestones, updates = [], [], []
    if admin:
        projects = connection.execute(
            PROJECT_SELECT + """ WHERE projects.status IN ('Planned', 'Active') AND expected_end_date <= ?
            ORDER BY expected_end_date, projects.id""", (end,),
        ).fetchall()
        milestones = connection.execute(
            """SELECT m.*, p.name AS project_name FROM milestone_balances m JOIN projects p ON p.id = m.project_id
               WHERE m.due > 0 AND m.due_on <= ? ORDER BY m.due_on, m.id""", (end,),
        ).fetchall()
        updates = connection.execute(
            """SELECT h.task_id, t.title, h.status, h.progress, h.created_at, a.username
               FROM task_history h JOIN tasks t ON t.id = h.task_id
               LEFT JOIN accounts a ON a.id = h.actor_id
               WHERE h.event = 'Progress updated' ORDER BY h.id DESC LIMIT 20"""
        ).fetchall()
    return page("reminders.html", account=account, today=today.isoformat(), tasks=tasks,
                projects=projects, milestones=milestones, updates=updates)


@app.get("/reports")
@admin_required
def reports():
    slug = request.args.get("report", "income")
    if slug not in REPORTS:
        abort(404)
    connection = db()
    _, raw_keys, _, raw_filters = REPORTS[slug]
    supported = raw_filters.split()
    filter_choices = {
        "project": connection.execute("SELECT id, name FROM projects ORDER BY name, id").fetchall(),
        "client": connection.execute("SELECT id, name FROM clients ORDER BY name, id").fetchall(),
        "employee": connection.execute("SELECT id, name FROM employees ORDER BY name, id").fetchall(),
    }
    statuses = {"task_status": TASK_STATUSES, "category": EXPENSE_CATEGORIES,
                "payment_status": ("Paid", "Overdue", "Due today", "Upcoming")}
    values, errors = {}, {}
    for key in supported:
        if key == "date":
            for field in ("start", "end"):
                values[field] = request.args.get(field, "")
                validate_date(values, errors, field)
            if values["start"] and values["end"] and values["end"] < values["start"]:
                errors.setdefault("end", "End date must be on or after start date.")
        else:
            values[key] = request.args.get(key, "")
            allowed = {str(row["id"]) for row in filter_choices[key]} if key in filter_choices else statuses[key]
            if values[key] and values[key] not in allowed:
                errors[key] = "Choose an available filter value."
    all_keys = raw_keys.split()
    selected = set(request.args.getlist("column")) if "columns_set" in request.args else set(all_keys)
    keys = [key for key in all_keys if key in selected]
    if not keys:
        errors["column"] = "Select at least one column."
    title, rows = REPORTS[slug][0], []
    if not errors:
        title, _, rows = report_rows(connection, slug, {key: value for key, value in values.items() if value},
                                     company_today().isoformat())
        export = request.args.get("export")
        if export:
            if export not in ("csv", "xlsx", "pdf"):
                abort(400)
            content, mime_type = make_export(export, title, keys, rows)
            return send_file(content, mimetype=mime_type, as_attachment=True,
                             download_name=f"tref-{slug}.{export}")
    return page("reports.html", account=g.account, reports=REPORTS, slug=slug, title=title,
                all_keys=all_keys, keys=keys, labels=COLUMN_LABELS, rows=rows[:50], row_count=len(rows),
                supported=supported, choices=filter_choices, status_choices=statuses,
                values=values, errors=errors, display_value=display_value), 422 if errors else 200


def check_backup(connection):
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")}
    expected = {"accounts", "sessions", "clients", "projects", "employees", "tasks",
                "payments", "expenses", "documents", "document_revisions"}
    if version != len(MIGRATIONS) or not expected <= tables:
        raise click.ClickException("Choose a TREF database from this application version.")
    if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise click.ClickException("The database integrity check failed.")


@app.cli.command("backup-db")
@click.argument("destination", type=click.Path(path_type=Path, dir_okay=False))
def backup_database(destination):
    """Create a consistent SQLite backup, including document revisions."""
    if not DATABASE.is_file():
        raise click.ClickException("Initialize the database before making a backup.")
    destination = destination.resolve()
    try:
        descriptor = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as error:
        raise click.ClickException("The backup destination already exists.") from error
    os.close(descriptor)
    try:
        with closing(sqlite3.connect(DATABASE)) as source, closing(sqlite3.connect(destination)) as backup:
            source.backup(backup)
            check_backup(backup)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    click.echo(f"Backup created at {destination}.")


@app.cli.command("restore-db")
@click.argument("source_path", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.confirmation_option(prompt="Restore this backup into the configured database? Stop the server before continuing.")
def restore_database(source_path):
    """Restore a verified TREF backup while the web server is stopped."""
    if source_path.resolve() == DATABASE.resolve():
        raise click.ClickException("Choose a backup separate from the live database.")
    DATABASE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=DATABASE.parent) as staging_dir:
        staged_path = Path(staging_dir) / "restore.sqlite3"
        with closing(sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True)) as source,              closing(sqlite3.connect(staged_path)) as staged:
            source.backup(staged)
            check_backup(staged)
            with staged:
                staged.execute("DELETE FROM sessions")
                staged.execute("DELETE FROM login_attempts")
            DATABASE.touch(mode=0o600, exist_ok=True)
            with closing(sqlite3.connect(DATABASE)) as destination:
                staged.backup(destination)
    click.echo("Database restored. Existing sessions have been cleared.")
