-- 0048_card_stage_dates.sql
-- Track entry timestamps for all 4 workflow list stages (To Do, In Progress, Review, Done via completed_at)

ALTER TABLE cards ADD COLUMN IF NOT EXISTS todo_at DATETIME NULL DEFAULT NULL;
ALTER TABLE cards ADD COLUMN IF NOT EXISTS in_progress_at DATETIME NULL DEFAULT NULL;
ALTER TABLE cards ADD COLUMN IF NOT EXISTS review_at DATETIME NULL DEFAULT NULL;

-- Backfill existing cards based on their current list
UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.todo_at = COALESCE(c.todo_at, c.created_at)
WHERE LOWER(TRIM(l.name)) IN ('to do', 'todo', 'to-do', 'backlog');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.in_progress_at = COALESCE(c.in_progress_at, c.created_at)
WHERE LOWER(TRIM(l.name)) IN ('in progress', 'in-progress', 'doing', 'wip');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.review_at = COALESCE(c.review_at, c.created_at)
WHERE LOWER(TRIM(l.name)) IN ('review', 'in review', 'in-review', 'qa');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.completed_at = COALESCE(c.completed_at, c.created_at)
WHERE l.is_done_list = 1
   OR LOWER(TRIM(l.name)) IN ('done', 'completed', 'finished', 'closed');
