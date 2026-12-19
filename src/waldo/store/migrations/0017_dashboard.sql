-- 0017 Dashboard history (ADR-048): one value per metric and day, for the trend lines

CREATE TABLE dashboard_history (
    day             TEXT NOT NULL,              -- YYYY-MM-DD, local time
    metric          TEXT NOT NULL,
    value           REAL NOT NULL,
    PRIMARY KEY (day, metric)
) WITHOUT ROWID;
