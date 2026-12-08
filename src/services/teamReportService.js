// server/src/services/teamReportService.js
// Single source of truth for the simplified, fair Team Report (Delivery vs QA / Testers).

const DONE_LIST_NAMES = ['done', 'completed', 'complete', 'closed', 'finished', 'resolved'];

const TEAM_REPORT_THRESHOLDS = {
  minItemsForPct: 3,
  atRiskMinOverdueCount: 3,
  atRiskMinOverduePct: 30,
  slowFloorDays: 5,
  slowMultiplier: 1.5,
  atRiskFloorDays: 10,
  atRiskMultiplier: 2.0,
  atRiskSlowPct: 50
};

function sqlIsDone(cardAlias = 'c', listAlias = 'l') {
  return `(${cardAlias}.is_complete = 1 OR COALESCE(${listAlias}.is_done_list, 0) = 1 OR LOWER(TRIM(${listAlias}.name)) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))`;
}

function sqlIsNotDone(cardAlias = 'c', listAlias = 'l') {
  return `(${cardAlias}.is_complete = 0 AND COALESCE(${listAlias}.is_done_list, 0) = 0 AND LOWER(TRIM(${listAlias}.name)) NOT IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))`;
}

function sqlIsReviewListName(expr) {
  const e = `LOWER(COALESCE(${expr}, ''))`;
  return `(${e} LIKE '%review%' OR ${e} LIKE '%qa%' OR ${e} LIKE '%test%' OR ${e} LIKE '%verify%' OR ${e} LIKE '%audit%')`;
}

function classifyListStage(listName, isDone = false, isArchived = false) {
  if (isArchived) return 'archived';
  if (isDone) return 'done';
  const name = (listName || '').toLowerCase().trim();
  if (DONE_LIST_NAMES.includes(name)) return 'done';
  if (name.includes('review') || name.includes('qa') || name.includes('test') || name.includes('verify') || name.includes('audit')) {
    return 'review';
  }
  if (name.includes('progress') || name.includes('doing') || name.includes('wip') || name.includes('working') || name.includes('dev') || name.includes('active')) {
    return 'in_progress';
  }
  if (name.includes('todo') || name.includes('to do') || name.includes('to-do') || name.includes('backlog') || name.includes('open') || name.includes('new') || name.includes('ready') || name.includes('pending')) {
    return 'todo';
  }
  return 'in_progress';
}

function buildTimeframeClause(columnExpr, timeframe) {
  if (timeframe === '7d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 7 DAY)`;
  if (timeframe === '30d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 30 DAY)`;
  if (timeframe === '90d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 90 DAY)`;
  if (timeframe === 'this_month') return `AND ${columnExpr} >= DATE_FORMAT(NOW(), '%Y-%m-%d' )`; // replaced below
  return '';
}

function getTimeframeSql(columnExpr, timeframe) {
  if (timeframe === '7d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 7 DAY)`;
  if (timeframe === '30d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 30 DAY)`;
  if (timeframe === '90d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 90 DAY)`;
  if (timeframe === 'this_month') return `AND ${columnExpr} >= DATE_FORMAT(NOW(), '%Y-%m-01')`;
  return '';
}

function computeStatus({
  totalInPeriod,
  openCount,
  overdueCount,
  completedCount = 0,
  avgCycleDays = null,
  slowCompletedCount = 0,
  completedLateCount = 0,
  slowThresholdDays = TEAM_REPORT_THRESHOLDS.slowFloorDays,
  atRiskThresholdDays = TEAM_REPORT_THRESHOLDS.atRiskFloorDays
}) {
  if (totalInPeriod === 0 && openCount === 0) {
    return { code: 'no_work', label: 'No work in period' };
  }

  const overduePct = openCount > 0 ? (overdueCount / openCount) * 100 : (overdueCount > 0 ? 100 : 0);
  const slowOrLateCount = Math.max(Number(slowCompletedCount || 0), Number(completedLateCount || 0));
  const slowOrLatePct = completedCount > 0 ? (slowOrLateCount / completedCount) * 100 : 0;

  if (
    overdueCount >= TEAM_REPORT_THRESHOLDS.atRiskMinOverdueCount ||
    overduePct > TEAM_REPORT_THRESHOLDS.atRiskMinOverduePct ||
    (completedCount >= TEAM_REPORT_THRESHOLDS.minItemsForPct && (
      (avgCycleDays !== null && avgCycleDays > atRiskThresholdDays) ||
      slowOrLatePct > TEAM_REPORT_THRESHOLDS.atRiskSlowPct
    ))
  ) {
    return { code: 'at_risk', label: 'At risk' };
  }

  if (
    overdueCount > 0 ||
    (avgCycleDays !== null && avgCycleDays > slowThresholdDays) ||
    slowCompletedCount > 0 ||
    completedLateCount > 0
  ) {
    return { code: 'needs_attention', label: 'Needs attention' };
  }

  return { code: 'on_track', label: 'On track' };
}

function buildSummary({ isTester, metrics }) {
  if (isTester) {
    const {
      raised,
      verified_closed,
      awaiting_verification,
      open_overdue,
      own_tasks = 0,
      own_completed = 0,
      own_overdue = 0
    } = metrics;
    if (raised === 0) {
      if (own_tasks > 0) {
        const ownPct = own_tasks >= TEAM_REPORT_THRESHOLDS.minItemsForPct
          ? `${Math.round((own_completed / own_tasks) * 100)}%`
          : 'n/a';
        const base = `Completed ${own_completed} of ${own_tasks} assigned (${ownPct})`;
        return own_overdue > 0 ? `${base}, ${own_overdue} overdue` : base;
      }
      return 'No cards raised or assigned in this period';
    }
    if (own_tasks > 0) {
      const totalOverdue = open_overdue + own_overdue;
      const base = `Raised ${raised} card${raised === 1 ? '' : 's'} for others (${verified_closed} verified) · ${own_completed}/${own_tasks} assigned done`;
      return totalOverdue > 0 ? `${base}, ${totalOverdue} overdue` : base;
    }
    const base = `Raised ${raised} card${raised === 1 ? '' : 's'} for others, ${verified_closed} verified, ${awaiting_verification} awaiting verification`;
    return open_overdue > 0 ? `${base}, ${open_overdue} overdue` : base;
  }

  const {
    assigned,
    completed,
    overdue,
    completion_pct,
    avg_cycle_days = null,
    slow_completed_count = 0,
    completed_late_count = 0
  } = metrics;
  if (assigned === 0 && metrics.open === 0) {
    return 'No assigned cards in this period';
  }
  const pctStr = completion_pct === null ? 'n/a' : `${completion_pct}%`;
  const parts = [`Completed ${completed} of ${assigned} assigned (${pctStr})`];
  if (overdue > 0) parts.push(`${overdue} overdue`);
  if (avg_cycle_days !== null && completed > 0) parts.push(`Avg ${avg_cycle_days}d`);
  if (slow_completed_count > 0) parts.push(`${slow_completed_count} slow`);
  else if (completed_late_count > 0) parts.push(`${completed_late_count} late`);
  return parts.join(' · ');
}

/**
 * Computes lean, fair team report rows grouped into Delivery (is_tester=0) and QA/Testers (is_tester=1).
 */
async function computeTeamReport(db, { activeWsIds, allowedBoardIds, boardId = null, timeframe = 'all' }) {
  if (!activeWsIds?.length || !allowedBoardIds?.length) {
    return [];
  }

  const targetBoardIds = boardId ? [Number(boardId)] : allowedBoardIds.map(Number);
  const cardTimeClause = getTimeframeSql('c.created_at', timeframe);
  const raisedTimeClause = getTimeframeSql('c.created_at', timeframe);

  // 1. Member roster with is_tester flag
  const rosterRes = await db.query(
    `SELECT
       u.id,
       u.name,
       u.email,
       u.avatar_url,
       MAX(u.is_tester) AS is_tester,
       COALESCE(MAX(r.name), MAX(wm.role), 'Member') AS role_name
     FROM workspace_members wm
     JOIN users u ON wm.user_id = u.id
     LEFT JOIN roles r ON wm.role_id = r.id
     WHERE wm.workspace_id IN (?)
     GROUP BY u.id, u.name, u.email, u.avatar_url
     ORDER BY u.name ASC`,
    [activeWsIds]
  );

  if (rosterRes.length === 0) return [];

  // 1b. Workspace benchmark cycle time (assigned -> completed) for dynamic slow-turnaround thresholds
  const startRefSql = 'COALESCE(c.first_moved_or_assigned_at, c.created_at)';
  const validDoneDurationSql = `c.completed_at IS NOT NULL AND c.completed_at >= ${startRefSql}`;
  const cycleDaysSql = `TIMESTAMPDIFF(HOUR, ${startRefSql}, c.completed_at) / 24.0`;

  const [wsCycleRow] = await db.query(
    `SELECT AVG(${cycleDaysSql}) AS ws_avg_cycle_days
     FROM cards c
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND ${sqlIsDone('c', 'l')}
       AND ${validDoneDurationSql}
       ${cardTimeClause}`,
    [activeWsIds, targetBoardIds]
  );

  const workspaceAvgCycleDays = wsCycleRow?.ws_avg_cycle_days != null
    ? Math.round(Number(wsCycleRow.ws_avg_cycle_days) * 10) / 10
    : null;
  const slowThresholdDays = Math.round(
    Math.max(
      TEAM_REPORT_THRESHOLDS.slowFloorDays,
      workspaceAvgCycleDays !== null ? workspaceAvgCycleDays * TEAM_REPORT_THRESHOLDS.slowMultiplier : 0
    ) * 10
  ) / 10;
  const atRiskThresholdDays = Math.round(
    Math.max(
      TEAM_REPORT_THRESHOLDS.atRiskFloorDays,
      workspaceAvgCycleDays !== null ? workspaceAvgCycleDays * TEAM_REPORT_THRESHOLDS.atRiskMultiplier : 0
    ) * 10
  ) / 10;

  // 2. Delivery metrics (assigned & completed include archived cards; open & overdue exclude archived)
  const doneByMemberSql = `
    ${sqlIsDone('c', 'l')} ${cardTimeClause}
    AND (
      EXISTS (SELECT 1 FROM card_completed_by ccb WHERE ccb.card_id = c.id AND ccb.user_id = cm.user_id)
      OR (
        NOT EXISTS (SELECT 1 FROM card_completed_by ccb2 WHERE ccb2.card_id = c.id)
        AND (c.completed_by = cm.user_id OR c.completed_by IS NULL)
      )
    )
  `;

  const deliveryRes = await db.query(
    `SELECT
       cm.user_id,
       COUNT(DISTINCT CASE WHEN 1=1 ${cardTimeClause} THEN c.id END) AS assigned_in_period,
       COUNT(DISTINCT CASE WHEN ${doneByMemberSql} THEN c.id END) AS completed_in_period,
       COUNT(DISTINCT CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} THEN c.id END) AS open_now,
       COUNT(DISTINCT CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS overdue_now,
       ROUND(AVG(CASE WHEN ${doneByMemberSql} AND ${validDoneDurationSql} THEN ${cycleDaysSql} END), 1) AS avg_cycle_days,
       COUNT(DISTINCT CASE WHEN ${doneByMemberSql} AND ${validDoneDurationSql} AND ${cycleDaysSql} > ? THEN c.id END) AS slow_completed_count,
       COUNT(DISTINCT CASE WHEN ${doneByMemberSql} AND c.due_date IS NOT NULL AND c.completed_at IS NOT NULL AND c.completed_at > c.due_date THEN c.id END) AS completed_late_count
     FROM card_members cm
     JOIN cards c ON cm.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
     GROUP BY cm.user_id`,
    [slowThresholdDays, activeWsIds, targetBoardIds]
  );

  // 3. QA / Tester metrics: cards raised for others (raised & verified include archived; open counts exclude archived)
  const qaRes = await db.query(
    `SELECT
       ra.user_id,
       COUNT(DISTINCT CASE WHEN 1=1 ${raisedTimeClause} THEN c.id END) AS raised_in_period,
       COUNT(DISTINCT CASE WHEN ${sqlIsDone('c', 'l')} ${raisedTimeClause} THEN c.id END) AS verified_closed,
       COUNT(DISTINCT CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND ${sqlIsReviewListName('l.name')} THEN c.id END) AS awaiting_verification,
       COUNT(DISTINCT CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} THEN c.id END) AS open_raised,
       COUNT(DISTINCT CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS open_overdue
     FROM (
       SELECT user_id, card_id FROM card_assigners
       UNION
       SELECT assigned_by_user_id AS user_id, card_id FROM card_members WHERE assigned_by_user_id IS NOT NULL
       UNION
       SELECT user_id, card_id FROM activity_log WHERE action_type = 'created_card' AND card_id IS NOT NULL AND user_id IS NOT NULL
     ) ra
     JOIN cards c ON ra.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND EXISTS (
         SELECT 1 FROM card_members cm2
         WHERE cm2.card_id = c.id AND cm2.user_id != ra.user_id
       )
     GROUP BY ra.user_id`,
    [activeWsIds, targetBoardIds]
  );

  const deliveryMap = new Map(deliveryRes.map((r) => [Number(r.user_id), r]));
  const qaMap = new Map(qaRes.map((r) => [Number(r.user_id), r]));

  return rosterRes.map((m) => {
    const uid = Number(m.id);
    const isTester = Boolean(m.is_tester);
    const d = deliveryMap.get(uid) || {};
    const q = qaMap.get(uid) || {};

    if (isTester) {
      const raised = Number(q.raised_in_period || 0);
      const verifiedClosed = Number(q.verified_closed || 0);
      const awaitingVerification = Number(q.awaiting_verification || 0);
      const openRaised = Number(q.open_raised || 0);
      const openOverdue = Number(q.open_overdue || 0);
      const ownTasks = Number(d.assigned_in_period || 0);
      const ownCompleted = Number(d.completed_in_period || 0);
      const ownOpen = Number(d.open_now || 0);
      const ownOverdue = Number(d.overdue_now || 0);
      const resolutionPct = raised >= TEAM_REPORT_THRESHOLDS.minItemsForPct
        ? Math.round((verifiedClosed / raised) * 100)
        : null;

      const metrics = {
        raised,
        verified_closed: verifiedClosed,
        awaiting_verification: awaitingVerification,
        open_overdue: openOverdue,
        resolution_pct: resolutionPct,
        own_tasks: ownTasks,
        own_completed: ownCompleted,
        own_open: ownOpen,
        own_overdue: ownOverdue
      };
      const status = computeStatus({
        totalInPeriod: raised + ownTasks,
        openCount: openRaised + ownOpen,
        overdueCount: openOverdue + ownOverdue
      });

      return {
        id: uid,
        name: m.name,
        email: m.email,
        avatar_url: m.avatar_url,
        role: m.role_name || 'Member',
        is_tester: true,
        member_type: 'qa',
        metrics,
        status,
        summary: buildSummary({ isTester: true, metrics })
      };
    }

    const assigned = Number(d.assigned_in_period || 0);
    const completed = Number(d.completed_in_period || 0);
    const open = Number(d.open_now || 0);
    const overdue = Number(d.overdue_now || 0);
    const avgCycleDays = d.avg_cycle_days != null ? Number(d.avg_cycle_days) : null;
    const slowCompletedCount = Number(d.slow_completed_count || 0);
    const completedLateCount = Number(d.completed_late_count || 0);
    const completionPct = assigned >= TEAM_REPORT_THRESHOLDS.minItemsForPct
      ? Math.round((completed / assigned) * 100)
      : null;

    const metrics = {
      assigned,
      completed,
      open,
      overdue,
      completion_pct: completionPct,
      avg_cycle_days: avgCycleDays,
      slow_completed_count: slowCompletedCount,
      completed_late_count: completedLateCount,
      slow_threshold_days: slowThresholdDays
    };
    const status = computeStatus({
      totalInPeriod: assigned,
      openCount: open,
      overdueCount: overdue,
      completedCount: completed,
      avgCycleDays,
      slowCompletedCount,
      completedLateCount,
      slowThresholdDays,
      atRiskThresholdDays
    });

    return {
      id: uid,
      name: m.name,
      email: m.email,
      avatar_url: m.avatar_url,
      role: m.role_name || 'Member',
      is_tester: false,
      member_type: 'delivery',
      metrics,
      status,
      summary: buildSummary({ isTester: false, metrics })
    };
  });
}

/**
 * Lazy-loaded details for ReportMemberDetailsDrawer.
 */
async function getMemberReportDetails(db, {
  targetUserId,
  activeWsIds,
  allowedBoardIds,
  boardId = null,
  timeframe = 'all'
}) {
  const targetBoardIds = boardId ? [Number(boardId)] : allowedBoardIds.map(Number);
  const timeClause = getTimeframeSql('c.created_at', timeframe);

  // Verify target user is in at least one active workspace
  const [userRow] = await db.query(
    `SELECT u.id, u.name, u.email, u.avatar_url, u.is_tester,
            COALESCE(MAX(r.name), MAX(wm.role), 'Member') AS role_name
     FROM workspace_members wm
     JOIN users u ON wm.user_id = u.id
     LEFT JOIN roles r ON wm.role_id = r.id
     WHERE wm.workspace_id IN (?) AND u.id = ?
     GROUP BY u.id, u.name, u.email, u.avatar_url, u.is_tester`,
    [activeWsIds, targetUserId]
  );

  if (!userRow) return null;

  const isTester = Boolean(userRow.is_tester);

  // Fetch raised cards (for QA) or assigned cards (for Delivery), plus own cards for QA
  const raisedRows = isTester ? await db.query(
    `SELECT DISTINCT
       c.id, c.title, c.due_date, c.is_complete, c.is_archived, c.created_at,
       c.first_moved_or_assigned_at, c.completed_at,
       l.name AS list_name, l.is_done_list,
       b.id AS board_id, b.name AS board_name,
       w.id AS workspace_id, w.name AS workspace_name,
       'raised' AS relation_kind,
       CASE WHEN ${sqlIsDone('c', 'l')} THEN 1 ELSE 0 END AS is_done,
       CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue
     FROM (
       SELECT user_id, card_id FROM card_assigners WHERE user_id = ?
       UNION
       SELECT assigned_by_user_id AS user_id, card_id FROM card_members WHERE assigned_by_user_id = ?
       UNION
       SELECT user_id, card_id FROM activity_log WHERE action_type = 'created_card' AND user_id = ? AND card_id IS NOT NULL
     ) ra
     JOIN cards c ON ra.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     JOIN workspaces w ON b.workspace_id = w.id
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND EXISTS (SELECT 1 FROM card_members cm2 WHERE cm2.card_id = c.id AND cm2.user_id != ?)
       ${timeClause}
     ORDER BY c.is_archived ASC, is_overdue DESC, is_done ASC, c.due_date ASC, c.id DESC
     LIMIT 500`,
    [targetUserId, targetUserId, targetUserId, activeWsIds, targetBoardIds, targetUserId]
  ) : [];

  const assignedRows = await db.query(
    `SELECT DISTINCT
       c.id, c.title, c.due_date, c.is_complete, c.is_archived, c.created_at,
       c.first_moved_or_assigned_at, c.completed_at,
       l.name AS list_name, l.is_done_list,
       b.id AS board_id, b.name AS board_name,
       w.id AS workspace_id, w.name AS workspace_name,
       'assigned' AS relation_kind,
       CASE WHEN ${sqlIsDone('c', 'l')} THEN 1 ELSE 0 END AS is_done,
       CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue
     FROM card_members cm
     JOIN cards c ON cm.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     JOIN workspaces w ON b.workspace_id = w.id
     WHERE cm.user_id = ?
       AND b.workspace_id IN (?)
       AND b.id IN (?)
       ${timeClause}
     ORDER BY c.is_archived ASC, is_overdue DESC, is_done ASC, c.due_date ASC, c.id DESC
     LIMIT 500`,
    [targetUserId, activeWsIds, targetBoardIds]
  );

  // Merge without duplicates while preserving both is_raised & is_assigned flags
  const cardMap = new Map();
  raisedRows.forEach((r) => {
    cardMap.set(Number(r.id), { ...r, is_raised: true, is_assigned: false });
  });
  assignedRows.forEach((r) => {
    const id = Number(r.id);
    if (cardMap.has(id)) {
      cardMap.get(id).is_assigned = true;
    } else {
      cardMap.set(id, { ...r, is_raised: false, is_assigned: true });
    }
  });

  const mergedRows = Array.from(cardMap.values());
  const cardIds = mergedRows.map((r) => Number(r.id));
  const assigneesMap = {};
  if (cardIds.length > 0) {
    const memberRows = await db.query(
      `SELECT cm.card_id, u.id, u.name, u.avatar_url
       FROM card_members cm
       JOIN users u ON cm.user_id = u.id
       WHERE cm.card_id IN (?)`,
      [cardIds]
    );
    memberRows.forEach((mr) => {
      if (!assigneesMap[mr.card_id]) assigneesMap[mr.card_id] = [];
      assigneesMap[mr.card_id].push({ id: Number(mr.id), name: mr.name, avatar_url: mr.avatar_url });
    });
  }

  // Also fetch computed summary row for this member (includes slow_threshold_days)
  const allMembers = await computeTeamReport(db, { activeWsIds, allowedBoardIds, boardId, timeframe });
  const summaryRow = allMembers.find((m) => m.id === Number(targetUserId)) || null;
  const slowThresholdDays = summaryRow?.metrics?.slow_threshold_days ?? TEAM_REPORT_THRESHOLDS.slowFloorDays;

  const cards = mergedRows.map((r) => {
    const isDone = Boolean(r.is_done);
    const isArchived = Boolean(r.is_archived);
    const isOverdue = Boolean(r.is_overdue);
    const stage = classifyListStage(r.list_name, isDone, isArchived);
    let statusChip = 'Open';
    if (isArchived) statusChip = 'Archived';
    else if (r.relation_kind === 'raised') {
      if (isDone) statusChip = 'Verified';
      else if (stage === 'review') statusChip = 'Awaiting verification';
      else if (isOverdue) statusChip = 'Overdue';
      else statusChip = 'Raised';
    } else {
      if (isDone) statusChip = 'Done';
      else if (isOverdue) statusChip = 'Overdue';
      else statusChip = 'Open';
    }

    let cycleDays = null;
    if (isDone && r.completed_at) {
      const startMs = new Date(r.first_moved_or_assigned_at || r.created_at).getTime();
      const endMs = new Date(r.completed_at).getTime();
      if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
        cycleDays = Math.round(((endMs - startMs) / (1000 * 60 * 60 * 24)) * 10) / 10;
      }
    }
    const isSlow = cycleDays !== null && cycleDays > slowThresholdDays;
    const completedLate = Boolean(isDone && r.due_date && r.completed_at && new Date(r.completed_at) > new Date(r.due_date));

    return {
      id: Number(r.id),
      title: r.title,
      board_id: Number(r.board_id),
      board_name: r.board_name,
      workspace_id: Number(r.workspace_id),
      workspace_name: r.workspace_name,
      list_name: r.list_name,
      stage,
      due_date: r.due_date,
      is_archived: isArchived,
      is_done: isDone,
      is_overdue: isOverdue,
      cycle_days: cycleDays,
      is_slow: isSlow,
      completed_late: completedLate,
      relation_kind: r.relation_kind,
      is_raised: Boolean(r.is_raised),
      is_assigned: Boolean(r.is_assigned),
      status_chip: statusChip,
      assignees: assigneesMap[r.id] || []
    };
  });

  return {
    member: summaryRow || {
      id: Number(userRow.id),
      name: userRow.name,
      email: userRow.email,
      avatar_url: userRow.avatar_url,
      role: userRow.role_name || 'Member',
      is_tester: isTester,
      member_type: isTester ? 'qa' : 'delivery',
      metrics: isTester
        ? { raised: 0, verified_closed: 0, awaiting_verification: 0, open_overdue: 0, resolution_pct: null, own_tasks: 0 }
        : { assigned: 0, completed: 0, open: 0, overdue: 0, completion_pct: null },
      status: { code: 'no_work', label: 'No work in period' },
      summary: ''
    },
    cards
  };
}


const STATUS_ORDER = {
  at_risk: 0,
  needs_attention: 1,
  on_track: 2,
  no_work: 3
};

/**
 * Computes paginated Team Report (default 20 members per page) with server-side search & needs_attention filtering.
 */
async function computeTeamReportPaginated(db, {
  activeWsIds,
  allowedBoardIds,
  boardId = null,
  timeframe = 'all',
  page = 1,
  limit = 20,
  search = '',
  needsAttentionOnly = false
}) {
  const allMembers = await computeTeamReport(db, { activeWsIds, allowedBoardIds, boardId, timeframe });

  // Sort deterministically: most completed (or verified_closed + own_completed for QA) on top, then total assigned/raised, then name
  const getCompletedCount = (m) => (
    m.is_tester
      ? Number(m.metrics?.verified_closed || 0) + Number(m.metrics?.own_completed || 0)
      : Number(m.metrics?.completed || 0)
  );
  const getTotalCount = (m) => (
    m.is_tester
      ? Number(m.metrics?.raised || 0) + Number(m.metrics?.own_tasks || 0)
      : Number(m.metrics?.assigned || 0)
  );
  const sorted = [...allMembers].sort((a, b) => {
    const ca = getCompletedCount(a);
    const cb = getCompletedCount(b);
    if (cb !== ca) return cb - ca;
    const ta = getTotalCount(a);
    const tb = getTotalCount(b);
    if (tb !== ta) return tb - ta;
    return (a.name || '').localeCompare(b.name || '');
  });

  const attentionCount = sorted.filter(
    (m) => m.status?.code === 'needs_attention' || m.status?.code === 'at_risk'
  ).length;

  const q = String(search || '').trim().toLowerCase();
  const filtered = sorted.filter((m) => {
    if (q && !(m.name || '').toLowerCase().includes(q) && !(m.email || '').toLowerCase().includes(q)) {
      return false;
    }
    if (needsAttentionOnly && m.status?.code !== 'needs_attention' && m.status?.code !== 'at_risk') {
      return false;
    }
    return true;
  });

  const safeLimit = Math.max(1, Math.min(100, Number(limit) || 20));
  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / safeLimit));
  const safePage = Math.max(1, Math.min(totalPages, Number(page) || 1));
  const offset = (safePage - 1) * safeLimit;
  const members = filtered.slice(offset, offset + safeLimit);

  return {
    members,
    pagination: {
      page: safePage,
      limit: safeLimit,
      total,
      total_pages: totalPages,
      attention_count: attentionCount,
      total_all_members: sorted.length
    }
  };
}

module.exports = {
  DONE_LIST_NAMES,
  TEAM_REPORT_THRESHOLDS,
  sqlIsDone,
  sqlIsNotDone,
  classifyListStage,
  computeStatus,
  buildSummary,
  computeTeamReport,
  computeTeamReportPaginated,
  getMemberReportDetails
};
