// server/src/services/dashboardService.js
// Role-aware dynamic dashboard data service for Meridian.

const { sqlIsDone, sqlIsNotDone, sqlIsReviewListName, classifyListStage } = require('./teamReportService');
const { userHasPermission } = require('../middleware/permissions');

function buildWeekDaysSkeleton() {
  const now = new Date();
  const dayOfWeek = now.getDay(); // 0=Sun, 1=Mon, ...
  const diffToMon = dayOfWeek === 0 ? -6 : 1 - dayOfWeek;
  const monday = new Date(now);
  monday.setHours(0, 0, 0, 0);
  monday.setDate(now.getDate() + diffToMon);

  const labels = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const days = [];
  for (let i = 0; i < 7; i++) {
    const d = new Date(monday);
    d.setDate(monday.getDate() + i);
    const yyyy = d.getFullYear();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    days.push({
      day: labels[i],
      date: `${yyyy}-${mm}-${dd}`,
      count: 0,
      completed: 0
    });
  }
  return { days, startDate: days[0].date };
}

const MAIN_ACTIVITY_TYPES = [
  'created_card',
  'copied_card',
  'moved_card',
  'marked_complete',
  'card_completed',
  'marked_incomplete',
  'archived_card',
  'card_archived',
  'unarchived_card',
  'card_restored',
  'deleted_card',
  'card_deleted'
];

function formatActivityText(row) {
  const type = (row.action_type || '').toLowerCase();
  const title = row.card_title ? `"${row.card_title}"` : 'a task';
  if (type === 'created_card') return `Created ${title}`;
  if (type === 'copied_card') return `Copied ${title}`;
  if (type === 'marked_complete' || type === 'card_completed') return `Completed ${title}`;
  if (type === 'marked_incomplete') return `Reopened ${title}`;
  if (type === 'moved_card') return `Moved ${title}`;
  if (type === 'archived_card' || type === 'card_archived') return `Archived ${title}`;
  if (type === 'unarchived_card' || type === 'card_restored') return `Restored ${title}`;
  if (type === 'deleted_card' || type === 'card_deleted') return `Deleted ${title}`;
  return `Updated ${title}`;
}

async function computeWorkspaceDashboard(db, { userId, workspaceId, req = null }) {
  const uid = Number(userId);
  const wsId = Number(workspaceId);

  // 1. User profile + role on current workspace
  const [userRow] = await db.query(
    `SELECT u.id, u.name, u.email, u.avatar_url, u.is_tester,
            COALESCE(r.name, wm.role, 'Team Member') AS role_name,
            COALESCE(r.is_system, 0) AS is_system,
            COALESCE(r.rank, 0) AS role_rank
     FROM users u
     LEFT JOIN workspace_members wm ON wm.user_id = u.id AND wm.workspace_id = ? AND wm.status != 'deactivated'
     LEFT JOIN roles r ON wm.role_id = r.id OR (wm.role_id IS NULL AND wm.role = r.name)
     WHERE u.id = ?
     LIMIT 1`,
    [wsId, uid]
  );

  if (!userRow) return null;

  const roleName = userRow.role_name || 'Team Member';
  const roleLower = roleName.toLowerCase();
  const isOwner = roleLower === 'owner' || roleLower === 'super admin' || Number(userRow.role_rank) >= 100;
  const isAdmin = !isOwner && roleLower === 'admin';
  const isPm = !isOwner && !isAdmin && roleLower === 'project manager';
  const isTester = Boolean(userRow.is_tester);

  const canViewReports = isOwner || await userHasPermission(uid, wsId, 'report.view_project', db, null, req);
  const canCreateBoard = isOwner || isAdmin || isPm || await userHasPermission(uid, wsId, 'project.create', db, null, req);
  const canInvite = isOwner || isAdmin || await userHasPermission(uid, wsId, 'member.invite', db, null, req);
  const canViewManagement = isOwner || isAdmin || isPm || canViewReports;

  let dashboardMode = 'member';
  if (isOwner) dashboardMode = 'owner';
  else if (isAdmin) dashboardMode = 'admin';
  else if (isPm) dashboardMode = 'pm';
  else if (isTester) dashboardMode = 'qa';

  // 2. All accessible non-archived boards in the CURRENT workspace that this user has permission on
  const accessibleBoards = await db.query(
    `SELECT DISTINCT
       b.id,
       b.name,
       b.background_color AS background,
       b.workspace_id,
       b.created_at,
       w.name AS workspace_name
     FROM boards b
     JOIN workspaces w ON b.workspace_id = w.id AND w.is_archived = 0
     LEFT JOIN workspace_members wm ON wm.workspace_id = w.id AND wm.user_id = ? AND wm.status != 'deactivated'
     LEFT JOIN roles r ON wm.role_id = r.id OR (wm.role_id IS NULL AND wm.role = r.name)
     LEFT JOIN board_members bm ON bm.board_id = b.id AND bm.user_id = ?
     WHERE b.is_archived = 0
       AND b.workspace_id = ?
       AND (
         bm.user_id IS NOT NULL
         OR LOWER(COALESCE(r.name, wm.role, '')) IN ('owner', 'super admin', 'admin')
         OR (wm.user_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM board_members bm2 WHERE bm2.board_id = b.id))
       )
     ORDER BY b.id DESC`,
    [uid, uid, wsId]
  );

  const allBoardIds = accessibleBoards.map((b) => Number(b.id));
  const currentWsBoardIds = accessibleBoards
    .filter((b) => Number(b.workspace_id) === wsId)
    .map((b) => Number(b.id));

  // 3. Personal Stats & Top Boards (across ALL accessible boards)
  let personalStats = {
    total_assigned: 0,
    completed: 0,
    in_progress: 0,
    overdue: 0,
    due_this_week: 0,
    in_review: 0,
    todo_count: 0,
    in_progress_count: 0,
    review_count: 0,
    awaiting_verification: 0
  };
  let topBoardsPersonal = [];
  let priorityTasks = [];
  let completedRecent = [];
  let calendarDueDates = [];
  let personalRecentActivities = [];
  const { days: personalWeekDays, startDate: weekStartDate } = buildWeekDaysSkeleton();

  if (allBoardIds.length > 0) {
    // 3a. Personal card summary
    const [pStatRow] = await db.query(
      `SELECT
         COUNT(DISTINCT c.id) AS total_assigned,
         COUNT(DISTINCT CASE WHEN ${sqlIsDone('c', 'l')} THEN c.id END) AS completed,
         COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} THEN c.id END) AS in_progress,
         COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS overdue,
         COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date >= CURDATE() AND c.due_date < DATE_ADD(CURDATE(), INTERVAL 7 DAY) THEN c.id END) AS due_this_week,
         COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} AND ${sqlIsReviewListName('l.name')} THEN c.id END) AS in_review
       FROM card_members cm
       JOIN cards c ON cm.card_id = c.id AND c.is_archived = 0
       JOIN lists l ON c.list_id = l.id
       WHERE cm.user_id = ?
         AND l.board_id IN (?)`,
      [uid, allBoardIds]
    );

    const openStageRows = await db.query(
      `SELECT DISTINCT c.id, l.name AS list_name, COALESCE(l.is_done_list, 0) AS is_done_list
       FROM card_members cm
       JOIN cards c ON cm.card_id = c.id AND c.is_archived = 0
       JOIN lists l ON c.list_id = l.id
       WHERE cm.user_id = ?
         AND l.board_id IN (?)
         AND ${sqlIsNotDone('c', 'l')}`,
      [uid, allBoardIds]
    );

    let todoCount = 0;
    let inProgressStageCount = 0;
    let reviewStageCount = 0;
    for (const row of openStageRows) {
      const stage = classifyListStage(row.list_name, Boolean(row.is_done_list));
      if (stage === 'todo') todoCount += 1;
      else if (stage === 'review') reviewStageCount += 1;
      else inProgressStageCount += 1;
    }

    personalStats = {
      total_assigned: Number(pStatRow?.total_assigned || 0),
      completed: Number(pStatRow?.completed || 0),
      in_progress: Number(pStatRow?.in_progress || 0),
      overdue: Number(pStatRow?.overdue || 0),
      due_this_week: Number(pStatRow?.due_this_week || 0),
      in_review: Number(pStatRow?.in_review || 0),
      todo_count: todoCount,
      in_progress_count: inProgressStageCount,
      review_count: reviewStageCount,
      awaiting_verification: 0
    };

    if (isTester) {
      const [qaAwaitRow] = await db.query(
        `SELECT COUNT(DISTINCT c.id) AS awaiting_verification
         FROM (
           SELECT user_id, card_id FROM card_assigners WHERE user_id = ?
           UNION
           SELECT assigned_by_user_id AS user_id, card_id FROM card_members WHERE assigned_by_user_id = ?
         ) ra
         JOIN cards c ON ra.card_id = c.id AND c.is_archived = 0
         JOIN lists l ON c.list_id = l.id
         WHERE l.board_id IN (?)
           AND ${sqlIsNotDone('c', 'l')}
           AND ${sqlIsReviewListName('l.name')}`,
        [uid, uid, allBoardIds]
      );
      personalStats.awaiting_verification = Number(qaAwaitRow?.awaiting_verification || 0);
    }

    // 3b. Board-level stats (total cards, completed, and user's assigned count)
    const boardStatRows = await db.query(
      `SELECT
         l.board_id,
         COUNT(DISTINCT c.id) AS total_cards,
         COUNT(DISTINCT CASE WHEN ${sqlIsDone('c', 'l')} THEN c.id END) AS completed_cards,
         COUNT(DISTINCT CASE WHEN cm.user_id IS NOT NULL THEN c.id END) AS my_assigned,
         COUNT(DISTINCT CASE WHEN cm.user_id IS NOT NULL AND ${sqlIsDone('c', 'l')} THEN c.id END) AS my_completed,
         COUNT(DISTINCT CASE WHEN cm.user_id IS NOT NULL AND ${sqlIsNotDone('c', 'l')} THEN c.id END) AS my_open,
         COUNT(DISTINCT CASE WHEN cm.user_id IS NOT NULL AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS my_overdue
       FROM lists l
       LEFT JOIN cards c ON c.list_id = l.id AND c.is_archived = 0
       LEFT JOIN card_members cm ON cm.card_id = c.id AND cm.user_id = ?
       WHERE l.board_id IN (?)
       GROUP BY l.board_id`,
      [uid, allBoardIds]
    );
    const boardStatsMap = new Map(boardStatRows.map((r) => [Number(r.board_id), r]));

    // Fetch up to 4 member avatars per board
    const boardMemberRows = await db.query(
      `SELECT bm.board_id, u.id, u.name, u.avatar_url
       FROM board_members bm
       JOIN users u ON bm.user_id = u.id
       WHERE bm.board_id IN (?)
       ORDER BY bm.board_id, u.name ASC`,
      [allBoardIds]
    );
    const boardMembersMap = new Map();
    for (const mr of boardMemberRows) {
      const bid = Number(mr.board_id);
      if (!boardMembersMap.has(bid)) boardMembersMap.set(bid, []);
      const arr = boardMembersMap.get(bid);
      if (arr.length < 4) {
        arr.push({ id: Number(mr.id), name: mr.name, avatar_url: mr.avatar_url });
      }
    }

    topBoardsPersonal = accessibleBoards
      .map((b) => {
        const bid = Number(b.id);
        const st = boardStatsMap.get(bid) || {};
        const totalCards = Number(st.total_cards || 0);
        const completedCards = Number(st.completed_cards || 0);
        const myAssigned = Number(st.my_assigned || 0);
        const myCompleted = Number(st.my_completed || 0);
        const myOpen = Number(st.my_open || 0);
        const myOverdue = Number(st.my_overdue || 0);
        const completionPct = totalCards > 0 ? Math.round((completedCards / totalCards) * 100) : 0;

        return {
          id: bid,
          name: b.name,
          background: b.background || 'blue',
          workspace_id: Number(b.workspace_id),
          workspace_name: b.workspace_name,
          total_cards: totalCards,
          completed_cards: completedCards,
          completion_pct: completionPct,
          my_assigned: myAssigned,
          my_completed: myCompleted,
          my_open: myOpen,
          my_overdue: myOverdue,
          members: boardMembersMap.get(bid) || []
        };
      })
      .sort((a, b) => {
        if (b.my_assigned !== a.my_assigned) return b.my_assigned - a.my_assigned;
        if (b.my_open !== a.my_open) return b.my_open - a.my_open;
        return b.total_cards - a.total_cards;
      });

    // 3c. Personal Weekly Activity (Mon-Sun)
    const weekRows = await db.query(
      `SELECT
         DATE(al.created_at) AS day_date,
         COUNT(*) AS actions_count,
         COUNT(CASE WHEN al.action_type IN ('marked_complete', 'card_completed') THEN 1 END) AS completed_count
       FROM activity_log al
       JOIN cards c ON al.card_id = c.id
       JOIN lists l ON c.list_id = l.id
       WHERE al.user_id = ?
         AND l.board_id IN (?)
         AND DATE(al.created_at) >= ?
       GROUP BY DATE(al.created_at)`,
      [uid, allBoardIds, weekStartDate]
    );
    const weekMap = new Map(
      weekRows.map((r) => [
        r.day_date instanceof Date ? r.day_date.toISOString().slice(0, 10) : String(r.day_date).slice(0, 10),
        r
      ])
    );
    for (const d of personalWeekDays) {
      const hit = weekMap.get(d.date);
      if (hit) {
        d.count = Number(hit.actions_count || 0);
        d.completed = Number(hit.completed_count || 0);
      }
    }

    // 3d. Priority Open Tasks assigned to user
    priorityTasks = await db.query(
      `SELECT
         c.id,
         c.title,
         c.due_date,
         l.name AS list_name,
         b.id AS board_id,
         b.name AS board_name,
         w.id AS workspace_id,
         w.name AS workspace_name,
         CASE WHEN c.due_date IS NOT NULL AND c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue
       FROM card_members cm
       JOIN cards c ON cm.card_id = c.id AND c.is_archived = 0
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
       JOIN workspaces w ON b.workspace_id = w.id
       WHERE cm.user_id = ?
         AND l.board_id IN (?)
         AND ${sqlIsNotDone('c', 'l')}
       ORDER BY is_overdue DESC, (c.due_date IS NULL) ASC, c.due_date ASC, c.id DESC
       LIMIT 8`,
      [uid, allBoardIds]
    );

    // 3e. Recently Completed Cards by user
    completedRecent = await db.query(
      `SELECT
         c.id,
         c.title,
         c.completed_at,
         b.id AS board_id,
         b.name AS board_name,
         b.background_color AS background,
         w.id AS workspace_id,
         w.name AS workspace_name
       FROM card_members cm
       JOIN cards c ON cm.card_id = c.id AND c.is_archived = 0
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
       JOIN workspaces w ON b.workspace_id = w.id
       WHERE cm.user_id = ?
         AND l.board_id IN (?)
         AND ${sqlIsDone('c', 'l')}
       ORDER BY COALESCE(c.completed_at, c.created_at) DESC, c.id DESC
       LIMIT 5`,
      [uid, allBoardIds]
    );

    // 3f. Calendar Due Dates (open tasks assigned to user in current +/- 1 month window)
    const calRows = await db.query(
      `SELECT
         DATE(c.due_date) AS due_day,
         c.id,
         c.title,
         b.id AS board_id,
         b.name AS board_name,
         w.id AS workspace_id,
         CASE WHEN c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue
       FROM card_members cm
       JOIN cards c ON cm.card_id = c.id AND c.is_archived = 0
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id
       JOIN workspaces w ON b.workspace_id = w.id
       WHERE cm.user_id = ?
         AND l.board_id IN (?)
         AND ${sqlIsNotDone('c', 'l')}
         AND c.due_date IS NOT NULL
         AND c.due_date >= DATE_SUB(CURDATE(), INTERVAL 35 DAY)
         AND c.due_date <= DATE_ADD(CURDATE(), INTERVAL 45 DAY)
       ORDER BY c.due_date ASC`,
      [uid, allBoardIds]
    );
    const calMap = new Map();
    for (const r of calRows) {
      const key = r.due_day instanceof Date ? r.due_day.toISOString().slice(0, 10) : String(r.due_day).slice(0, 10);
      if (!calMap.has(key)) calMap.set(key, { date: key, count: 0, overdue_count: 0, tasks: [] });
      const entry = calMap.get(key);
      entry.count += 1;
      if (r.is_overdue) entry.overdue_count += 1;
      entry.tasks.push({
        id: Number(r.id),
        title: r.title,
        board_id: Number(r.board_id),
        board_name: r.board_name,
        workspace_id: Number(r.workspace_id),
        is_overdue: Boolean(r.is_overdue)
      });
    }
    calendarDueDates = Array.from(calMap.values());

    // 3g. Recent Activities on user's boards
    const actRows = await db.query(
      `SELECT
         al.id,
         al.action_type,
         al.created_at,
         al.card_id,
         u.id AS actor_id,
         u.name AS actor_name,
         u.avatar_url AS actor_avatar,
         c.title AS card_title,
         b.id AS board_id,
         b.name AS board_name,
         b.workspace_id
       FROM activity_log al
       JOIN users u ON al.user_id = u.id
       LEFT JOIN cards c ON al.card_id = c.id
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id
       WHERE l.board_id IN (?)
         AND al.action_type IN (?)
       ORDER BY al.created_at DESC
       LIMIT 6`,
      [allBoardIds, MAIN_ACTIVITY_TYPES]
    );
    personalRecentActivities = actRows.map((r) => ({
      id: Number(r.id),
      actor_id: Number(r.actor_id),
      actor_name: Number(r.actor_id) === uid ? 'You' : r.actor_name,
      actor_avatar: r.actor_avatar,
      action_type: r.action_type,
      description: formatActivityText(r),
      card_id: r.card_id ? Number(r.card_id) : null,
      board_id: Number(r.board_id),
      board_name: r.board_name,
      workspace_id: Number(r.workspace_id),
      created_at: r.created_at
    }));
  }

  // 4. Management / Owner / Admin / PM Overview (only if permitted)
  let management = null;
  if (canViewManagement) {
    const scopeBoardIds = currentWsBoardIds;
    const { days: mgmtWeekDays, startDate: mgmtWeekStart } = buildWeekDaysSkeleton();

    let mgmtStats = {
      total_tasks: 0,
      completed_tasks: 0,
      open_tasks: 0,
      overdue_tasks: 0,
      in_review_tasks: 0,
      completion_pct: 0,
      active_boards: scopeBoardIds.length,
      total_members: 0,
      pending_invites: 0
    };
    let trackerPulse = {
      updated_today: 0,
      blocked: 0,
      not_updated: 0,
      total_members: 0
    };
    let attentionTasks = [];
    let mgmtActivities = [];

    if (scopeBoardIds.length > 0) {
      const [mStatRow] = await db.query(
        `SELECT
           COUNT(DISTINCT c.id) AS total_tasks,
           COUNT(DISTINCT CASE WHEN ${sqlIsDone('c', 'l')} THEN c.id END) AS completed_tasks,
           COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} THEN c.id END) AS open_tasks,
           COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS overdue_tasks,
           COUNT(DISTINCT CASE WHEN ${sqlIsNotDone('c', 'l')} AND ${sqlIsReviewListName('l.name')} THEN c.id END) AS in_review_tasks
         FROM cards c
         JOIN lists l ON c.list_id = l.id
         WHERE c.is_archived = 0
           AND l.board_id IN (?)`,
        [scopeBoardIds]
      );

      const totalTasks = Number(mStatRow?.total_tasks || 0);
      const completedTasks = Number(mStatRow?.completed_tasks || 0);
      mgmtStats.total_tasks = totalTasks;
      mgmtStats.completed_tasks = completedTasks;
      mgmtStats.open_tasks = Number(mStatRow?.open_tasks || 0);
      mgmtStats.overdue_tasks = Number(mStatRow?.overdue_tasks || 0);
      mgmtStats.in_review_tasks = Number(mStatRow?.in_review_tasks || 0);
      mgmtStats.completion_pct = totalTasks > 0 ? Math.round((completedTasks / totalTasks) * 100) : 0;

      // Weekly team velocity
      const mWeekRows = await db.query(
        `SELECT
           DATE(al.created_at) AS day_date,
           COUNT(*) AS actions_count,
           COUNT(CASE WHEN al.action_type IN ('marked_complete', 'card_completed') THEN 1 END) AS completed_count
         FROM activity_log al
         JOIN cards c ON al.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         WHERE l.board_id IN (?)
           AND DATE(al.created_at) >= ?
         GROUP BY DATE(al.created_at)`,
        [scopeBoardIds, mgmtWeekStart]
      );
      const mWeekMap = new Map(
        mWeekRows.map((r) => [
          r.day_date instanceof Date ? r.day_date.toISOString().slice(0, 10) : String(r.day_date).slice(0, 10),
          r
        ])
      );
      for (const d of mgmtWeekDays) {
        const hit = mWeekMap.get(d.date);
        if (hit) {
          d.count = Number(hit.actions_count || 0);
          d.completed = Number(hit.completed_count || 0);
        }
      }

      // Attention Queue (overdue or awaiting review)
      attentionTasks = await db.query(
        `SELECT
           c.id,
           c.title,
           c.due_date,
           l.name AS list_name,
           b.id AS board_id,
           b.name AS board_name,
           w.id AS workspace_id,
           CASE WHEN c.due_date IS NOT NULL AND c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue,
           CASE WHEN ${sqlIsReviewListName('l.name')} THEN 1 ELSE 0 END AS is_review
         FROM cards c
         JOIN lists l ON c.list_id = l.id
         JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
         JOIN workspaces w ON b.workspace_id = w.id
         WHERE c.is_archived = 0
           AND l.board_id IN (?)
           AND ${sqlIsNotDone('c', 'l')}
           AND ((c.due_date IS NOT NULL AND c.due_date < NOW()) OR ${sqlIsReviewListName('l.name')})
         ORDER BY is_overdue DESC, c.due_date ASC, c.id DESC
         LIMIT 6`,
        [scopeBoardIds]
      );

      // Recent team activities
      const mActRows = await db.query(
        `SELECT
           al.id,
           al.action_type,
           al.created_at,
           al.card_id,
           u.id AS actor_id,
           u.name AS actor_name,
           u.avatar_url AS actor_avatar,
           c.title AS card_title,
           b.id AS board_id,
           b.name AS board_name,
           b.workspace_id
         FROM activity_log al
         JOIN users u ON al.user_id = u.id
         LEFT JOIN cards c ON al.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         JOIN boards b ON l.board_id = b.id
         WHERE l.board_id IN (?)
           AND al.action_type IN (?)
         ORDER BY al.created_at DESC
         LIMIT 6`,
        [scopeBoardIds, MAIN_ACTIVITY_TYPES]
      );
      mgmtActivities = mActRows.map((r) => ({
        id: Number(r.id),
        actor_id: Number(r.actor_id),
        actor_name: Number(r.actor_id) === uid ? 'You' : r.actor_name,
        actor_avatar: r.actor_avatar,
        action_type: r.action_type,
        description: formatActivityText(r),
        card_id: r.card_id ? Number(r.card_id) : null,
        board_id: Number(r.board_id),
        board_name: r.board_name,
        workspace_id: Number(r.workspace_id),
        created_at: r.created_at
      }));
    }

    // Member & Daily Tracker pulse for active workspace
    const [memCountRow] = await db.query(
      `SELECT COUNT(DISTINCT user_id) AS total_members
       FROM workspace_members
       WHERE workspace_id = ? AND status != 'deactivated'`,
      [wsId]
    );
    mgmtStats.total_members = Number(memCountRow?.total_members || 0);

    try {
      const [invRow] = await db.query(
        `SELECT COUNT(*) AS pending_invites
         FROM invitations
         WHERE workspace_id = ? AND status = 'pending' AND (expires_at IS NULL OR expires_at > NOW())`,
        [wsId]
      );
      mgmtStats.pending_invites = Number(invRow?.pending_invites || 0);
    } catch {
      mgmtStats.pending_invites = 0;
    }

    try {
      const checkinRows = await db.query(
        `SELECT DISTINCT dc.user_id, dc.status, dc.blocker
         FROM daily_checkins dc
         JOIN workspace_members wm ON wm.user_id = dc.user_id AND wm.workspace_id = ? AND wm.status != 'deactivated'
         WHERE DATE(dc.created_at) = CURDATE()`,
        [wsId]
      );
      const updatedIds = new Set();
      const blockedIds = new Set();
      for (const ci of checkinRows) {
        updatedIds.add(Number(ci.user_id));
        if (ci.status === 'blocked' || (ci.blocker && String(ci.blocker).trim())) {
          blockedIds.add(Number(ci.user_id));
        }
      }
      trackerPulse = {
        total_members: mgmtStats.total_members,
        updated_today: updatedIds.size,
        blocked: blockedIds.size,
        not_updated: Math.max(0, mgmtStats.total_members - updatedIds.size)
      };
    } catch {
      trackerPulse.total_members = mgmtStats.total_members;
    }

    const mgmtTopBoards = [...topBoardsPersonal]
      .filter((b) => (isOwner || isAdmin) || b.workspace_id === wsId)
      .sort((a, b) => {
        if (b.total_cards !== a.total_cards) return b.total_cards - a.total_cards;
        return b.completion_pct - a.completion_pct;
      });

    management = {
      scope: 'workspace',
      stats: mgmtStats,
      top_boards: mgmtTopBoards,
      weekly_velocity: mgmtWeekDays,
      daily_tracker_pulse: trackerPulse,
      attention_tasks: attentionTasks,
      recent_activities: mgmtActivities
    };
  }

  return {
    role_context: {
      role_name: roleName,
      is_owner: isOwner,
      is_admin: isAdmin,
      is_pm: isPm,
      is_tester: isTester,
      dashboard_mode: dashboardMode,
      can_view_management: canViewManagement,
      can_create_board: canCreateBoard,
      can_invite: canInvite
    },
    personal: {
      stats: personalStats,
      top_boards: topBoardsPersonal,
      weekly_activity: personalWeekDays,
      priority_tasks: priorityTasks,
      completed_recent: completedRecent,
      calendar_due_dates: calendarDueDates,
      recent_activities: personalRecentActivities
    },
    management
  };
}

module.exports = {
  computeWorkspaceDashboard
};
