-- Migration: 0056_card_delay_reasons.sql
-- Description: Stage-aware card delay reasons (assignee owns execution delays,
--              assigner owns review delays). Works for both due-date and no-due-date
--              aging SLAs, including existing cards on live servers.

CREATE TABLE IF NOT EXISTS card_delay_reasons (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  workspace_id BIGINT UNSIGNED NOT NULL,
  card_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  stage ENUM('execution', 'review') NOT NULL,
  responsible_role ENUM('assignee', 'assigner') NOT NULL,
  delay_trigger ENUM('due_date', 'aging_sla') NOT NULL,
  due_date_snapshot DATE NULL,
  reason_category VARCHAR(64) NULL,
  reason_text VARCHAR(500) NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  INDEX idx_cdr_ws_card (workspace_id, card_id),
  INDEX idx_cdr_card_stage (card_id, stage),
  INDEX idx_cdr_user (user_id),
  CONSTRAINT fk_cdr_workspace FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
  CONSTRAINT fk_cdr_card FOREIGN KEY (card_id) REFERENCES cards(id) ON DELETE CASCADE,
  CONSTRAINT fk_cdr_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
