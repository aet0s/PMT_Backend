-- 0054_team_contribution_indexes.sql
-- Indexes for fast event-date Team Contribution reporting and review-time analysis,
-- plus idempotent backfill of completed_at for any legacy done cards missing a completion timestamp.

CREATE INDEX IF NOT EXISTS idx_act_card_user_action_time
  ON activity_log (card_id, user_id, action_type, created_at);

CREATE INDEX IF NOT EXISTS idx_act_action_time_card
  ON activity_log (action_type, created_at, card_id, user_id);

CREATE INDEX IF NOT EXISTS idx_cards_completed_at
  ON cards (completed_at);

CREATE INDEX IF NOT EXISTS idx_cards_review_at
  ON cards (review_at);

CREATE INDEX IF NOT EXISTS idx_cards_complete_archived
  ON cards (is_complete, is_archived);

CREATE INDEX IF NOT EXISTS idx_card_members_assigned_by
  ON card_members (assigned_by_user_id, card_id);

-- Backfill completed_at for any done cards still missing completed_at
UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.completed_at = COALESCE(
  c.completed_at,
  (
    SELECT MAX(al.created_at)
    FROM activity_log al
    WHERE al.card_id = c.id
      AND al.action_type = 'moved_card'
      AND LOWER(COALESCE(JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to')), '')) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved')
  ),
  c.created_at
)
WHERE c.completed_at IS NULL
  AND (
    c.is_complete = 1
    OR l.is_done_list = 1
    OR LOWER(TRIM(l.name)) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved')
  );
