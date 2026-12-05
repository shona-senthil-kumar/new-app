CREATE TABLE documents (
    id INTEGER PRIMARY KEY,
    project_id INTEGER REFERENCES projects(id) ON DELETE RESTRICT,
    task_id INTEGER REFERENCES tasks(id) ON DELETE RESTRICT,
    payment_id INTEGER REFERENCES payments(id) ON DELETE RESTRICT,
    expense_id INTEGER REFERENCES expenses(id) ON DELETE RESTRICT,
    title TEXT NOT NULL COLLATE NOCASE CHECK (length(trim(title)) > 0),
    category TEXT NOT NULL,
    created_by INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((task_id IS NOT NULL) + (payment_id IS NOT NULL) + (expense_id IS NOT NULL) <= 1),
    CHECK (project_id IS NOT NULL OR expense_id IS NOT NULL)
);

CREATE TABLE document_revisions (
    document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL CHECK (revision > 0),
    filename TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    content BLOB NOT NULL CHECK (length(content) BETWEEN 1 AND 10485760),
    note TEXT NOT NULL DEFAULT '',
    uploaded_by INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
    uploaded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (document_id, revision),
    UNIQUE (document_id, sha256)
);

CREATE INDEX document_project ON documents(project_id);
CREATE INDEX document_task ON documents(task_id);
CREATE INDEX document_payment ON documents(payment_id);
CREATE INDEX document_expense ON documents(expense_id);
CREATE UNIQUE INDEX document_title_scope
    ON documents(COALESCE(project_id, 0), COALESCE(task_id, 0), COALESCE(payment_id, 0), COALESCE(expense_id, 0), title, category);
