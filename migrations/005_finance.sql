CREATE TABLE payment_milestones (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    label TEXT NOT NULL COLLATE NOCASE,
    kind TEXT NOT NULL CHECK (kind IN ('Advance', 'Milestone')),
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    due_on TEXT NOT NULL,
    UNIQUE (id, project_id),
    UNIQUE (project_id, label)
);

CREATE TABLE payments (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    milestone_id INTEGER,
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    received_on TEXT NOT NULL,
    mode TEXT NOT NULL,
    reference TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    upi_id TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (milestone_id, project_id) REFERENCES payment_milestones(id, project_id)
);

CREATE TABLE expenses (
    id INTEGER PRIMARY KEY,
    project_id INTEGER REFERENCES projects(id) ON DELETE RESTRICT,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    payee TEXT NOT NULL,
    amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
    spent_on TEXT NOT NULL,
    mode TEXT NOT NULL,
    reference TEXT NOT NULL DEFAULT '' COLLATE NOCASE
);

CREATE INDEX payments_by_project ON payments(project_id);
CREATE INDEX payments_by_milestone ON payments(milestone_id);
CREATE INDEX expenses_by_project ON expenses(project_id);
CREATE INDEX milestones_by_due_date ON payment_milestones(due_on);
CREATE UNIQUE INDEX payments_reference ON payments(mode, reference) WHERE reference <> '';
CREATE UNIQUE INDEX expenses_reference ON expenses(mode, reference) WHERE reference <> '';

CREATE VIEW project_finance AS
WITH receipts AS (
    SELECT project_id, SUM(amount_paise) AS amount FROM payments GROUP BY project_id
), costs AS (
    SELECT project_id, SUM(amount_paise) AS amount FROM expenses GROUP BY project_id
)
SELECT projects.id AS project_id, projects.contract_paise,
       COALESCE(receipts.amount, 0) AS received,
       COALESCE(costs.amount, 0) AS spent,
       projects.contract_paise - COALESCE(receipts.amount, 0) AS balance,
       COALESCE(receipts.amount, 0) - COALESCE(costs.amount, 0) AS cash_result
FROM projects
LEFT JOIN receipts ON receipts.project_id = projects.id
LEFT JOIN costs ON costs.project_id = projects.id;

CREATE VIEW milestone_balances AS
SELECT payment_milestones.*, COALESCE(SUM(payments.amount_paise), 0) AS received,
       MAX(0, payment_milestones.amount_paise - COALESCE(SUM(payments.amount_paise), 0)) AS due
FROM payment_milestones
LEFT JOIN payments ON payments.milestone_id = payment_milestones.id
GROUP BY payment_milestones.id;
