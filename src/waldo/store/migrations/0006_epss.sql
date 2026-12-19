-- 0006 EPSS enrichment (ADR-028): the latest daily EPSS file, and the percentile beside the score.

CREATE TABLE epss_scores (
    cve             TEXT PRIMARY KEY,
    epss            REAL NOT NULL,              -- probability of exploitation in the next 30 days
    percentile      REAL NOT NULL               -- share of scored CVEs with the same or a lower score
) WITHOUT ROWID;

ALTER TABLE threats ADD COLUMN epss_percentile REAL;
