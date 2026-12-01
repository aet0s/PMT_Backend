-- 0052_fix_misflagged_done_lists.sql
-- Ensures non-done workflow lists (To Do, In Progress, Review) never have is_done_list = 1,
-- and resets is_complete / completed_at on cards inside those lists that were mistakenly marked complete.

UPDATE lists
SET is_done_list = 0
WHERE is_done_list = 1
  AND LOWER(TRIM(name)) IN ('to do', 'todo', 'to-do', 'backlog', 'in progress', 'in-progress', 'doing', 'wip', 'review', 'in review', 'in-review', 'qa');

UPDATE cards c
JOIN lists l ON c.list_id = l.id
SET c.is_complete = 0,
    c.completed_at = NULL,
    c.completed_by = NULL
WHERE LOWER(TRIM(l.name)) IN ('to do', 'todo', 'to-do', 'backlog', 'in progress', 'in-progress', 'doing', 'wip', 'review', 'in review', 'in-review', 'qa')
  AND (c.is_complete = 1 OR c.completed_at IS NOT NULL);
