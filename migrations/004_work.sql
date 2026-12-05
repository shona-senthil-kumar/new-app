CREATE TABLE employees (
    id INTEGER PRIMARY KEY,
    account_id INTEGER UNIQUE REFERENCES accounts(id) ON DELETE SET NULL,
    name TEXT NOT NULL CHECK (length(trim(name)) > 0),
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    designation TEXT NOT NULL,
    department TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    joined_on TEXT,
    skills TEXT NOT NULL DEFAULT ''
);

CREATE TABLE tasks (
    id INTEGER PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    parent_id INTEGER,
    title TEXT NOT NULL CHECK (length(trim(title)) > 0),
    description TEXT NOT NULL DEFAULT '',
    start_date TEXT,
    due_date TEXT,
    priority TEXT NOT NULL CHECK (priority IN ('Low', 'Medium', 'High', 'Urgent')),
    status TEXT NOT NULL CHECK (status IN ('Not started', 'In progress', 'Under review', 'Revision required', 'Completed', 'On hold')),
    progress INTEGER NOT NULL CHECK (progress BETWEEN 0 AND 100),
    UNIQUE (id, project_id),
    FOREIGN KEY (parent_id, project_id) REFERENCES tasks(id, project_id),
    CHECK (parent_id IS NULL OR parent_id <> id),
    CHECK (start_date IS NULL OR due_date IS NULL OR start_date <= due_date),
    CHECK (status <> 'Completed' OR progress = 100)
);

CREATE TABLE task_assignments (
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    employee_id INTEGER NOT NULL REFERENCES employees(id) ON DELETE RESTRICT,
    PRIMARY KEY (task_id, employee_id)
);

CREATE TABLE task_history (
    id INTEGER PRIMARY KEY,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    actor_id INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
    event TEXT NOT NULL,
    status TEXT NOT NULL,
    progress INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX task_project ON tasks (project_id, id);
CREATE INDEX task_deadline ON tasks (due_date, status);
CREATE INDEX task_assignee ON task_assignments (employee_id, task_id);
CREATE INDEX task_history_task ON task_history (task_id, id);
