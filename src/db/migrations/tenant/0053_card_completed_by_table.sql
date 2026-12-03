-- 0053_card_completed_by_table.sql
-- Tracks which assignee(s) actually completed a card (supports 1 or multiple assignees).
-- Backfills existing completed cards in live workspaces idempotently.

CREATE TABLE IF NOT EXISTS card_completed_by (
  card_id BIGINT UNSIGNED NOT NULL,
  user_id BIGINT UNSIGNED NOT NULL,
  recorded_by_user_id BIGINT UNSIGNED NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (card_id, user_id),
  INDEX idx_card_completed_by_user (user_id),
  CONSTRAINT fk_ccb_card FOREIGN KEY (card_id) REFERENCES cards(id) ON DELETE CASCADE,
  CONSTRAINT fk_ccb_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 1) Completed cards with exactly 1 assignee -> credit that assignee
INSERT IGNORE INTO card_completed_by (card_id, user_id, recorded_by_user_id)
SELECT c.id, MIN(cm.user_id), COALESCE(c.completed_by, MIN(cm.user_id))
FROM cards c
JOIN lists l ON c.list_id = l.id
JOIN card_members cm ON c.id = cm.card_id
WHERE (c.is_complete = 1 OR l.is_done_list = 1 OR LOWER(l.name) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))
GROUP BY c.id, c.completed_by
HAVING COUNT(DISTINCT cm.user_id) = 1;

-- 2) Completed cards with 2+ assignees -> credit the latest assignee who moved the card to Review / QA / Test
INSERT IGNORE INTO card_completed_by (card_id, user_id, recorded_by_user_id)
SELECT c.id, al.user_id, COALESCE(c.completed_by, al.user_id)
FROM cards c
JOIN lists l ON c.list_id = l.id
JOIN activity_log al ON al.card_id = c.id
JOIN card_members cm ON cm.card_id = c.id AND cm.user_id = al.user_id
WHERE (c.is_complete = 1 OR l.is_done_list = 1 OR LOWER(l.name) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))
  AND NOT EXISTS (SELECT 1 FROM card_completed_by existing WHERE existing.card_id = c.id)
  AND al.id = (
    SELECT al2.id
    FROM activity_log al2
    JOIN card_members cm2 ON cm2.card_id = c.id AND cm2.user_id = al2.user_id
    WHERE al2.card_id = c.id
      AND al2.action_type = 'moved_card'
      AND (
        LOWER(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(al2.meta_json, '$.to')), '')) LIKE '%review%'
        OR LOWER(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(al2.meta_json, '$.to')), '')) LIKE '%qa%'
        OR LOWER(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(al2.meta_json, '$.to')), '')) LIKE '%test%'
      )
    ORDER BY al2.created_at DESC, al2.id DESC
    LIMIT 1
  );

-- 3) Completed cards with 2+ assignees where cards.completed_by is one of the assignees -> credit that assignee
INSERT IGNORE INTO card_completed_by (card_id, user_id, recorded_by_user_id)
SELECT c.id, c.completed_by, c.completed_by
FROM cards c
JOIN lists l ON c.list_id = l.id
JOIN card_members cm ON c.id = cm.card_id AND cm.user_id = c.completed_by
WHERE (c.is_complete = 1 OR l.is_done_list = 1 OR LOWER(l.name) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))
  AND c.completed_by IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM card_completed_by existing WHERE existing.card_id = c.id);

-- 4) Legacy fallback: completed cards with 2+ assignees and no activity/completed_by match -> credit existing assignees so historical counts are preserved
INSERT IGNORE INTO card_completed_by (card_id, user_id, recorded_by_user_id)
SELECT c.id, cm.user_id, c.completed_by
FROM cards c
JOIN lists l ON c.list_id = l.id
JOIN card_members cm ON c.id = cm.card_id
WHERE (c.is_complete = 1 OR l.is_done_list = 1 OR LOWER(l.name) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))
  AND NOT EXISTS (SELECT 1 FROM card_completed_by existing WHERE existing.card_id = c.id);
