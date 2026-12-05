CREATE TABLE clients (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE CHECK (length(trim(name)) > 0),
    email TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    phone TEXT NOT NULL DEFAULT '',
    UNIQUE (name, email, phone)
);

CREATE TABLE projects (
    id INTEGER PRIMARY KEY,
    client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE RESTRICT,
    name TEXT NOT NULL COLLATE NOCASE CHECK (length(trim(name)) > 0),
    location TEXT NOT NULL COLLATE NOCASE CHECK (length(trim(location)) > 0),
    project_type TEXT NOT NULL CHECK (project_type IN ('Architectural', 'Structural', 'Construction', 'Interior', 'Consultancy', 'Other')),
    status TEXT NOT NULL CHECK (status IN ('Planned', 'Active', 'On hold', 'Completed')),
    scope TEXT NOT NULL DEFAULT '',
    start_date TEXT,
    expected_end_date TEXT,
    contract_paise INTEGER CHECK (contract_paise >= 0),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (start_date IS NULL OR expected_end_date IS NULL OR start_date <= expected_end_date),
    UNIQUE (client_id, name, location)
);

CREATE INDEX projects_status_deadline ON projects (status, expected_end_date);
