-- 0009 Fleet: detections in installed kernels that are not running (ADR-036)

ALTER TABLE fleet_vulns ADD COLUMN inactive_kernel INTEGER NOT NULL DEFAULT 0;
