"""Report definitions and exporters for the administrator workspace."""

import csv
from io import BytesIO, StringIO
from xml.sax.saxutils import escape


RECEIPTS = """SELECT r.received_on AS activity_date, p.name AS project, c.name AS client,
                     r.amount_paise AS amount, r.mode, r.reference, p.id AS project_id, c.id AS client_id
              FROM payments r JOIN projects p ON p.id = r.project_id JOIN clients c ON c.id = p.client_id"""
EXPENSES = """SELECT e.spent_on AS activity_date, COALESCE(p.name, 'Company overhead') AS project,
                     e.category, e.description, e.payee, e.amount_paise AS amount, e.mode, e.reference,
                     p.id AS project_id, p.client_id
              FROM expenses e LEFT JOIN projects p ON p.id = e.project_id"""
TASKS = """SELECT t.title AS task, p.name AS project, t.due_date AS activity_date,
                  t.status AS task_status, t.progress, p.id AS project_id, p.client_id,
                  t.id AS task_id,
                  (SELECT GROUP_CONCAT(e.name, ', ') FROM task_assignments a
                   JOIN employees e ON e.id = a.employee_id WHERE a.task_id = t.id) AS employee
           FROM tasks t JOIN projects p ON p.id = t.project_id"""
PROJECTS = """SELECT p.name AS project, c.name AS client, p.id AS project_id, c.id AS client_id,
                     p.status AS project_status, p.start_date AS activity_date, p.expected_end_date,
                     p.contract_paise AS contract, f.received, f.spent, f.balance, f.cash_result,
                     (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id) AS task_count,
                     (SELECT COUNT(*) FROM tasks t WHERE t.project_id = p.id AND t.status = 'Completed') AS finished
              FROM projects p JOIN clients c ON c.id = p.client_id
              JOIN project_finance f ON f.project_id = p.id"""

REPORTS = {
    "income": ("Company income", "activity_date project client amount mode reference", RECEIPTS, "date project client"),
    "expenses": ("Company expenses", "activity_date project category description payee amount mode reference",
                 EXPENSES, "date project client category"),
    "monthly": ("Monthly cash summary", "month received spent cash_result", None, "date project client"),
    "project-finance": ("Project financial statement", "project client contract received spent balance cash_result",
                        PROJECTS, "project client"),
    "client-payments": ("Client payments", "client project activity_date amount mode reference", RECEIPTS, "date project client"),
    "outstanding": ("Scheduled payments", "client project milestone activity_date amount received balance payment_status",
                    """SELECT c.name AS client, p.name AS project, m.label AS milestone, m.due_on AS activity_date,
                              m.amount_paise AS amount, m.received, m.due AS balance,
                              CASE WHEN m.due = 0 THEN 'Paid' WHEN m.due_on < :today THEN 'Overdue'
                                   WHEN m.due_on = :today THEN 'Due today' ELSE 'Upcoming' END AS payment_status,
                              p.id AS project_id, c.id AS client_id
                       FROM milestone_balances m JOIN projects p ON p.id = m.project_id
                       JOIN clients c ON c.id = p.client_id""", "date project client payment_status"),
    "employee-tasks": ("Employee tasks", "employee project task activity_date task_status progress", TASKS,
                       "date project client employee task_status"),
    "project-progress": ("Project progress", "project client project_status activity_date expected_end_date task_count finished",
                         PROJECTS, "date project client"),
    "overdue-tasks": ("Overdue tasks", "project task employee activity_date task_status progress", TASKS,
                      "date project client employee task_status"),
    "workload": ("Employee workload", "employee task_count finished pending overdue", None,
                 "date project client employee task_status"),
}

COLUMN_LABELS = {
    "activity_date": "Date", "project": "Project", "client": "Client", "amount": "Amount (INR)",
    "mode": "Payment mode", "reference": "Reference", "category": "Category", "description": "Description",
    "payee": "Payee", "month": "Month", "received": "Received (INR)", "spent": "Spent (INR)",
    "cash_result": "Net cash (INR)", "contract": "Contract (INR)", "balance": "Balance (INR)",
    "milestone": "Milestone", "payment_status": "Payment status", "employee": "Employee",
    "task": "Task", "task_status": "Task status", "progress": "Progress (%)", "project_status": "Project status",
    "expected_end_date": "Expected completion", "task_count": "Tasks", "finished": "Completed",
    "pending": "Pending", "overdue": "Overdue",
}
MONEY_COLUMNS = {"amount", "received", "spent", "cash_result", "contract", "balance"}
FILTER_EXPRESSIONS = {
    "start": "activity_date >= :start", "end": "activity_date <= :end", "project": "project_id = :project",
    "client": "client_id = :client", "category": "category = :category", "task_status": "task_status = :task_status",
    "payment_status": "payment_status = :payment_status",
    "employee": "EXISTS (SELECT 1 FROM task_assignments a WHERE a.task_id = source.task_id AND a.employee_id = :employee)",
}


def conditions(filters, extra=()):
    clauses = [FILTER_EXPRESSIONS[key] for key in filters] + list(extra)
    return " WHERE " + " AND ".join(clauses) if clauses else ""


def report_rows(connection, slug, filters, today):
    title, columns, source, _ = REPORTS[slug]
    keys = columns.split()
    parameters = filters | {"today": today}
    if slug == "monthly":
        query = """WITH source AS (
                    SELECT activity_date, project_id, client_id, amount AS received, 0 AS spent FROM (""" + RECEIPTS + """)
                    UNION ALL SELECT activity_date, project_id, client_id, 0, amount FROM (""" + EXPENSES + """)
                   )
                   SELECT substr(activity_date, 1, 7) AS month, SUM(received) AS received,
                          SUM(spent) AS spent, SUM(received) - SUM(spent) AS cash_result
                   FROM source""" + conditions(filters) + " GROUP BY month ORDER BY month DESC"
    elif slug == "workload":
        task_filters = {key: value for key, value in filters.items() if key != "employee"}
        query = """WITH source AS (""" + TASKS + """),
                   selected AS (SELECT * FROM source""" + conditions(task_filters) + """)
                   SELECT e.name AS employee, COUNT(t.task_id) AS task_count,
                          COUNT(*) FILTER (WHERE t.task_status = 'Completed') AS finished,
                          COUNT(*) FILTER (WHERE t.task_status <> 'Completed') AS pending,
                          COUNT(*) FILTER (WHERE t.task_status <> 'Completed' AND t.activity_date < :today) AS overdue
                   FROM employees e LEFT JOIN task_assignments a ON e.id = a.employee_id
                   LEFT JOIN selected t ON t.task_id = a.task_id"""
        if "employee" in filters:
            query += " WHERE e.id = :employee"
        query += " GROUP BY e.id ORDER BY e.name, e.id"
    else:
        extra = ("task_status <> 'Completed'", "activity_date < :today") if slug == "overdue-tasks" else ()
        ordering = "activity_date DESC" if "activity_date" in keys else "project COLLATE NOCASE"
        query = f"WITH source AS ({source}) SELECT {', '.join(keys)} FROM source" + conditions(filters, extra) + " ORDER BY " + ordering
    return title, keys, connection.execute(query, parameters).fetchall()


def display_value(key, value):
    if value is None:
        return ""
    if key in MONEY_COLUMNS:
        rupees, paise = divmod(abs(value), 100)
        return f"{'-' if value < 0 else ''}{rupees}.{paise:02d}"
    return str(value)


def make_export(kind, title, keys, rows):
    headers = [COLUMN_LABELS[key] for key in keys]
    if kind == "csv":
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(headers)
        for row in rows:
            cells = []
            for key in keys:
                raw = row[key]
                value = display_value(key, raw)
                if isinstance(raw, str) and (value.lstrip().startswith(("=", "+", "-", "@"))
                                               or value.startswith(("\t", "\r", "\n"))):
                    value = "'" + value
                cells.append(value)
            writer.writerow(cells)
        return BytesIO(output.getvalue().encode("utf-8-sig")), "text/csv"
    output = BytesIO()
    if kind == "xlsx":
        from openpyxl import Workbook
        from openpyxl.cell import WriteOnlyCell

        workbook = Workbook(write_only=True)
        worksheet = workbook.create_sheet("Report")
        worksheet.freeze_panes = "A2"
        worksheet.append(headers)
        for row in rows:
            cells = []
            for key in keys:
                value = row[key]
                if value is not None and key in MONEY_COLUMNS:
                    cell = WriteOnlyCell(worksheet, value=value / 100)
                    cell.number_format = "#,##0.00"
                else:
                    cell = WriteOnlyCell(worksheet, value=value)
                    if isinstance(value, str):
                        cell.data_type = "s"
                cells.append(cell)
            worksheet.append(cells)
        workbook.save(output)
        mime = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    else:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, TableStyle

        styles = getSampleStyleSheet()
        cell_style = ParagraphStyle("Report cell", fontSize=8, leading=10)
        document = SimpleDocTemplate(output, pagesize=landscape(A4), leftMargin=24, rightMargin=24,
                                     topMargin=24, bottomMargin=24, title=title)
        story = [Paragraph(escape(title), styles["Title"])]
        if rows:
            data = [[Paragraph(escape(label), cell_style) for label in headers]]
            data.extend([Paragraph(escape(display_value(key, row[key])), cell_style) for key in keys] for row in rows)
            table = LongTable(data, colWidths=[(document.width - 12) / len(keys)] * len(keys), repeatRows=1, splitInRow=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E9D5AD")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.HexColor("#79531F")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F6F0E5")]),
            ]))
            story.append(table)
        else:
            story.append(Paragraph("No records match the selected filters.", styles["BodyText"]))
        document.build(story)
        mime = "application/pdf"
    output.seek(0)
    return output, mime
