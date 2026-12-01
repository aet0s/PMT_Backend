-- 0049_backfill_card_stage_dates_from_audit.sql
-- Backfills todo_at, in_progress_at, review_at, and completed_at for all existing cards
-- from audit_events (and activity_log), ensuring live-server deployments automatically
-- populate accurate stage timestamps on boot.

-- 1. Every existing card gets To Do date = start_date / created_at if not already set
UPDATE cards
SET todo_at = COALESCE(todo_at, start_date, created_at)
WHERE todo_at IS NULL;

-- 2. Backfill In Progress timestamp from audit_events (latest move into In Progress)
UPDATE cards c
JOIN lists l ON c.list_id = l.id
LEFT JOIN (
  SELECT card_id, MAX(occurred_at) AS moved_at
  FROM audit_events
  WHERE action = 'card.moved'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta, '$.to')))) IN ('in progress', 'in-progress', 'doing', 'wip')
  GROUP BY card_id
) ae ON ae.card_id = c.id
LEFT JOIN (
  SELECT card_id, MAX(created_at) AS moved_at
  FROM activity_log
  WHERE action_type = 'moved_card'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta_json, '$.to')))) IN ('in progress', 'in-progress', 'doing', 'wip')
  GROUP BY card_id
) al ON al.card_id = c.id
SET c.in_progress_at = COALESCE(ae.moved_at, al.moved_at, c.created_at)
WHERE LOWER(TRIM(l.name)) IN ('in progress', 'in-progress', 'doing', 'wip', 'review', 'in review', 'in-review', 'qa', 'done', 'completed', 'finished', 'closed')
   OR l.is_done_list = 1;

-- 3. Backfill Review timestamp from audit_events / activity_log (latest move into Review)
UPDATE cards c
JOIN lists l ON c.list_id = l.id
LEFT JOIN (
  SELECT card_id, MAX(occurred_at) AS moved_at
  FROM audit_events
  WHERE action = 'card.moved'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta, '$.to')))) IN ('review', 'in review', 'in-review', 'qa')
  GROUP BY card_id
) ae ON ae.card_id = c.id
LEFT JOIN (
  SELECT card_id, MAX(created_at) AS moved_at
  FROM activity_log
  WHERE action_type = 'moved_card'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta_json, '$.to')))) IN ('review', 'in review', 'in-review', 'qa')
  GROUP BY card_id
) al ON al.card_id = c.id
SET c.review_at = COALESCE(ae.moved_at, al.moved_at, c.created_at)
WHERE LOWER(TRIM(l.name)) IN ('review', 'in review', 'in-review', 'qa', 'done', 'completed', 'finished', 'closed')
   OR l.is_done_list = 1;

-- 4. Backfill Done (End Date) from audit_events / activity_log if missing
UPDATE cards c
JOIN lists l ON c.list_id = l.id
LEFT JOIN (
  SELECT card_id, MAX(occurred_at) AS moved_at
  FROM audit_events
  WHERE action = 'card.moved'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta, '$.to')))) IN ('done', 'completed', 'finished', 'closed')
  GROUP BY card_id
) ae ON ae.card_id = c.id
LEFT JOIN (
  SELECT card_id, MAX(created_at) AS moved_at
  FROM activity_log
  WHERE action_type = 'moved_card'
    AND card_id IS NOT NULL
    AND LOWER(TRIM(JSON_UNQUOTE(JSON_EXTRACT(meta_json, '$.to')))) IN ('done', 'completed', 'finished', 'closed')
  GROUP BY card_id
) al ON al.card_id = c.id
SET c.completed_at = COALESCE(c.completed_at, ae.moved_at, al.moved_at, c.created_at)
WHERE l.is_done_list = 1
   OR LOWER(TRIM(l.name)) IN ('done', 'completed', 'finished', 'closed');

-- 5. Enforce strict current-stage consistency (reset future stages if card is currently in an earlier list)
UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.in_progress_at = NULL, c.review_at = NULL, c.completed_at = NULL
WHERE LOWER(TRIM(l.name)) IN ('to do', 'todo', 'to-do', 'backlog');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.review_at = NULL, c.completed_at = NULL
WHERE LOWER(TRIM(l.name)) IN ('in progress', 'in-progress', 'doing', 'wip');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.completed_at = NULL
WHERE LOWER(TRIM(l.name)) IN ('review', 'in review', 'in-review', 'qa');
