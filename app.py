import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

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
        migrations = ("001_auth.sql", "002_username.sql")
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


@app.get("/dashboard")
def dashboard():
    account = current_account()
    if account is None:
        return redirect(url_for("sign_in"))
    if account["role"] != "admin":
        abort(403)
    activity = db().execute(
        """SELECT event, created_at FROM audit_log WHERE account_id = ?
           ORDER BY id DESC LIMIT 5""",
        (account["id"],),
    ).fetchall()
    return page("workspace.html", account=account, activity=activity)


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
