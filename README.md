# TREF

TREF is a private workspace for a design and construction company. The first checkpoint implements username and password authentication, a signed-in landing page, and database initialization.

## Run locally

Use Python 3.12 or later.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
flask --app app init-db
flask --app app create-admin
APP_SECURE_COOKIES=0 waitress-serve --listen=127.0.0.1:3000 app:app
```

Open http://127.0.0.1:3000. The administrator command prompts for your username and a password of at least 10 characters. You can run database initialization again without clearing existing records.

For an HTTPS deployment, leave secure cookies enabled. Run behind a TLS-terminating reverse proxy and give the application persistent storage via `APP_DATABASE`, which should be an absolute path to a database file. Initialize the database and create an administrator on that host before signing in. When deploying behind a proxy, configure per-client login rate limiting at the proxy. The application's fallback uses the connection address.

Set `APP_OWNER_USERNAME` to the administrator username before launching the server to restrict the deployment to that account.

## Database and delivery plan

The first migration creates accounts, expiring sessions, sign-in attempt counters, and audit events. Passwords use scrypt hashes. The database stores session token hashes and a session expires after eight hours. Sign-out removes its session record.

1. **Authentication and database** — Sign-in, sign-out, administrator creation, account roles, protected workspace, and audit history.
2. **Dashboard and navigation** — Protected admin overview, dashboard sections, and empty states.
3. **Clients and projects** — Register and edit clients and projects, filter the project list, and review project metrics and scheduled completions.
4. **Employees and tasks** — Add employee profiles, project tasks and subtasks, assignments, task history, and the employee workspace.
5. **Finances and expenses** — Schedule advances and milestones, record partial receipts and expenses, and review project and company totals.
6. **Documents** — Organize private uploads by project, task, payment, and expense with revision history.
7. **Search, reminders, reports, and backups** — Search permitted records, view in-app reminders, export reports, and back up or restore the database.

## Employee sign-in

Add the employee profile in the dashboard first. On deployments intended for employees, leave `APP_OWNER_USERNAME` unset and run `flask --app app create-employee-login EMPLOYEE_ID` with the numeric part of the employee ID. The command prompts for a username and password, then links the account to the profile. Employees can access their assigned tasks and update progress or submit work for review. Admins control assignments, revisions, and completion.

## Financial totals

TREF stores INR amounts as integer paise. Project contract balance is contract value minus payments received. The company outstanding figure sums positive balances across projects with a contract value. Unallocated payments reduce the contract balance, and milestone balances only use payments linked to that milestone. Net cash is recorded receipts minus recorded expenses. When no project is selected on an expense, it counts as company overhead.

## Document storage

Uploads are limited to 10 MB per file and stored with revision metadata in the SQLite database. Back up the database using SQLite’s backup API or another consistent SQLite backup method. PDF and raster images offer inline preview. CAD and office files are available as downloads. Only administrators can access project and finance documents. Assigned employees can access files on their assigned tasks and upload deliverables and revisions to their own deliverables.

## Search, reminders, and reports

Search uses the account's data permissions. The Reminders page shows overdue and upcoming task deadlines, and administrators also see project completions, client payment deadlines, and recent employee progress updates. Reminders are displayed in the app.

Administrators can choose a report, apply its available filters, and pick columns for CSV, Excel, or PDF. The monthly cash summary uses the dates of recorded receipts and expenses. Project financial statements show lifetime balances.

## Backup and restore

Create a backup at a new path. The copy includes accounts, records, and uploaded files.

```sh
flask --app app backup-db /path/to/tref-backup.sqlite3
```

To restore, stop the server, make a fresh backup of the current database, then run:

```sh
flask --app app restore-db /path/to/tref-backup.sqlite3
```

Restore asks for confirmation. It replaces the database contents with the selected backup and clears sessions so everyone must sign in again. Keep backups in a private location. To schedule regular backups, run the backup command from your host's scheduler with a distinct destination for each run.
