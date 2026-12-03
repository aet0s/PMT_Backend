// server/src/services/teamContribution.js
// Single source of truth for Team Contribution metrics, lane assignment, status chips, and member detail lists.

const DONE_LIST_NAMES = ['done', 'completed', 'complete', 'closed', 'finished', 'resolved'];

const TEAM_CONTRIBUTION_THRESHOLDS = {
  onTimeMinPct: 70,
  onTimeMinCompleted: 5,
  minQualifyingForOnTime: 3,
  minReviewsForAvg: 3,
  reviewWaitingDaysThreshold: 3,
  reviewTimeMedianMultiplier: 2,
  reviewTimeMinAlertHours: 24,
  lightPeriodMaxActivity: 2
};

function sqlIsDone(cardAlias = 'c', listAlias = 'l') {
  return `(${cardAlias}.is_complete = 1 OR COALESCE(${listAlias}.is_done_list, 0) = 1 OR LOWER(TRIM(${listAlias}.name)) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))`;
}

function sqlIsNotDone(cardAlias = 'c', listAlias = 'l') {
  return `(${cardAlias}.is_complete = 0 AND COALESCE(${listAlias}.is_done_list, 0) = 0 AND LOWER(TRIM(${listAlias}.name)) NOT IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))`;
}

function sqlIsDoneListName(expr) {
  return `(LOWER(TRIM(COALESCE(${expr}, ''))) IN ('done', 'completed', 'complete', 'closed', 'finished', 'resolved'))`;
}

function sqlIsReviewListName(expr) {
  const e = `LOWER(COALESCE(${expr}, ''))`;
  return `(${e} LIKE '%review%' OR ${e} LIKE '%qa%' OR ${e} LIKE '%test%' OR ${e} LIKE '%verify%' OR ${e} LIKE '%audit%')`;
}

function classifyListStage(listName, isDone = false, isArchived = false) {
  if (isDone) return 'done';
  if (isArchived) return 'archived';
  const name = (listName || '').toLowerCase().trim();
  if (DONE_LIST_NAMES.some((n) => name === n || name.includes(n))) {
    return 'done';
  }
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

function getEventTimeframeClause(columnExpr, timeframe) {
  if (timeframe === '7d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 7 DAY)`;
  if (timeframe === '30d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 30 DAY)`;
  if (timeframe === '90d') return `AND ${columnExpr} >= DATE_SUB(NOW(), INTERVAL 90 DAY)`;
  if (timeframe === 'this_month') return `AND ${columnExpr} >= DATE_FORMAT(NOW(), '%Y-%m-01 00:00:00')`;
  return '';
}

function computeMedian(values) {
  const nums = values.filter((v) => v !== null && v !== undefined && !Number.isNaN(Number(v))).map(Number).sort((a, b) => a - b);
  if (nums.length === 0) return 0;
  const mid = Math.floor(nums.length / 2);
  return nums.length % 2 !== 0 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
}

/**
 * Compute lean, fair, event-date-based team contribution metrics for all workspace members.
 */
async function computeTeamContribution(db, { activeWsIds, allowedBoardIds, boardId = null, timeframe = 'all' }) {
  if (!activeWsIds?.length || !allowedBoardIds?.length) {
    return { members: [], meta: { thresholds: TEAM_CONTRIBUTION_THRESHOLDS, team_median_review_hours: 0 } };
  }

  const targetBoardIds = boardId ? [Number(boardId)] : allowedBoardIds.map(Number);
  const completedAtExpr = 'COALESCE(c.completed_at, c.created_at)';
  const doneTimeClause = getEventTimeframeClause(completedAtExpr, timeframe);
  const raisedTimeClause = getEventTimeframeClause('ra.event_at', timeframe);
  const actTimeClause = getEventTimeframeClause('al.created_at', timeframe);
  const ccbTimeClause = getEventTimeframeClause('COALESCE(c.completed_at, ccb.created_at)', timeframe);

  // 1. Base member roster
  const rosterRes = await db.query(
    `SELECT
       u.id,
       u.name,
       u.email,
       u.avatar_url,
       COALESCE(MAX(r.name), MAX(wm.role), 'Member') AS role_name
     FROM workspace_members wm
     JOIN users u ON wm.user_id = u.id
     LEFT JOIN roles r ON wm.role_id = r.id
     WHERE wm.workspace_id IN (?)
     GROUP BY u.id, u.name, u.email, u.avatar_url
     ORDER BY u.name ASC`,
    [activeWsIds]
  );

  if (rosterRes.length === 0) {
    return { members: [], meta: { thresholds: TEAM_CONTRIBUTION_THRESHOLDS, team_median_review_hours: 0 } };
  }

  // 2. Delivery Snapshot: Open now & Overdue now (NOT filtered by period)
  const snapshotRes = await db.query(
    `SELECT
       cm.user_id,
       COUNT(DISTINCT c.id) AS open_now,
       COUNT(DISTINCT CASE WHEN c.due_date IS NOT NULL AND c.due_date < NOW() THEN c.id END) AS overdue_now
     FROM card_members cm
     JOIN cards c ON cm.card_id = c.id
     JOIN lists l ON c.list_id = l.id AND l.is_archived = 0
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND ${sqlIsNotDone('c', 'l')}
     GROUP BY cm.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 3. Delivery Period Metrics: Done in period & On-time % (by completion event date, honoring card_completed_by)
  const deliveryPeriodRes = await db.query(
    `SELECT
       u.id AS user_id,
       COUNT(DISTINCT c.id) AS done_in_period,
       COUNT(DISTINCT CASE WHEN c.due_date IS NOT NULL THEN c.id END) AS on_time_qualifying,
       COUNT(DISTINCT CASE WHEN c.due_date IS NOT NULL AND ${completedAtExpr} <= c.due_date THEN c.id END) AS on_time_count
     FROM users u
     JOIN (
       SELECT ccb.user_id, ccb.card_id
       FROM card_completed_by ccb
       UNION
       SELECT cm.user_id, cm.card_id
       FROM card_members cm
       JOIN cards c0 ON cm.card_id = c0.id
       WHERE NOT EXISTS (SELECT 1 FROM card_completed_by ccb2 WHERE ccb2.card_id = c0.id)
         AND (c0.completed_by = cm.user_id OR c0.completed_by IS NULL)
     ) cred ON cred.user_id = u.id
     JOIN cards c ON cred.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND ${sqlIsDone('c', 'l')}
       ${doneTimeClause}
     GROUP BY u.id`,
    [activeWsIds, targetBoardIds]
  );

  // 4. Self-assigned cards completed or created in period (for transparency; excluded from Cards raised)
  const selfAssignedRes = await db.query(
    `SELECT
       cm.user_id,
       COUNT(DISTINCT c.id) AS self_assigned_in_period
     FROM card_members cm
     JOIN cards c ON cm.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND (
         cm.assigned_by_user_id = cm.user_id
         OR EXISTS (SELECT 1 FROM card_assigners ca WHERE ca.card_id = c.id AND ca.user_id = cm.user_id)
         OR EXISTS (SELECT 1 FROM activity_log al WHERE al.card_id = c.id AND al.user_id = cm.user_id AND al.action_type = 'created_card')
       )
       AND NOT EXISTS (
         SELECT 1 FROM card_members cm_other WHERE cm_other.card_id = c.id AND cm_other.user_id != cm.user_id
       )
       ${getEventTimeframeClause('COALESCE(c.completed_at, c.created_at)', timeframe)}
     GROUP BY cm.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 5. Quality: Cards raised for others in period (by creation/assignment event date, excluding self-only & archived)
  const raisedRes = await db.query(
    `SELECT
       ra.user_id,
       COUNT(DISTINCT c.id) AS cards_raised
     FROM (
       SELECT ca.user_id, ca.card_id, COALESCE(ca.created_at, c_ref.created_at) AS event_at
       FROM card_assigners ca
       JOIN cards c_ref ON ca.card_id = c_ref.id
       UNION ALL
       SELECT cm.assigned_by_user_id AS user_id, cm.card_id, c_ref.created_at AS event_at
       FROM card_members cm
       JOIN cards c_ref ON cm.card_id = c_ref.id
       WHERE cm.assigned_by_user_id IS NOT NULL
       UNION ALL
       SELECT al.user_id, al.card_id, al.created_at AS event_at
       FROM activity_log al
       WHERE al.action_type = 'created_card' AND al.card_id IS NOT NULL AND al.user_id IS NOT NULL
     ) ra
     JOIN cards c ON ra.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND EXISTS (
         SELECT 1 FROM card_members cm2
         WHERE cm2.card_id = c.id AND cm2.user_id != ra.user_id
       )
       ${raisedTimeClause}
     GROUP BY ra.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 6. Quality Snapshot: Waiting on others (open cards raised by user that are currently in To Do / In Progress, not Review/Done)
  const waitingOthersRes = await db.query(
    `SELECT
       ra.user_id,
       COUNT(DISTINCT c.id) AS waiting_on_others
     FROM (
       SELECT user_id, card_id FROM card_assigners
       UNION
       SELECT assigned_by_user_id AS user_id, card_id FROM card_members WHERE assigned_by_user_id IS NOT NULL
       UNION
       SELECT user_id, card_id FROM activity_log WHERE action_type = 'created_card' AND card_id IS NOT NULL AND user_id IS NOT NULL
     ) ra
     JOIN cards c ON ra.card_id = c.id
     JOIN lists l ON c.list_id = l.id AND l.is_archived = 0
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND ${sqlIsNotDone('c', 'l')}
       AND NOT ${sqlIsReviewListName('l.name')}
       AND EXISTS (
         SELECT 1 FROM card_members cm2
         WHERE cm2.card_id = c.id AND cm2.user_id != ra.user_id
       )
     GROUP BY ra.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 7. Quality Snapshot: Cards waiting in Review > 3 days for cards the person raised/assigned (for status chip)
  const waitingReviewAlertRes = await db.query(
    `SELECT
       ra.user_id,
       COUNT(DISTINCT c.id) AS waiting_in_review_over_3d
     FROM (
       SELECT user_id, card_id FROM card_assigners
       UNION
       SELECT assigned_by_user_id AS user_id, card_id FROM card_members WHERE assigned_by_user_id IS NOT NULL
       UNION
       SELECT user_id, card_id FROM activity_log WHERE action_type = 'created_card' AND card_id IS NOT NULL AND user_id IS NOT NULL
     ) ra
     JOIN cards c ON ra.card_id = c.id
     JOIN lists l ON c.list_id = l.id AND l.is_archived = 0
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND ${sqlIsNotDone('c', 'l')}
       AND ${sqlIsReviewListName('l.name')}
       AND COALESCE(c.review_at, c.created_at) < DATE_SUB(NOW(), INTERVAL ${TEAM_CONTRIBUTION_THRESHOLDS.reviewWaitingDaysThreshold} DAY)
       AND EXISTS (
         SELECT 1 FROM card_members cm2
         WHERE cm2.card_id = c.id AND cm2.user_id != ra.user_id
       )
     GROUP BY ra.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 8. Quality Period Metrics: Verified & closed + Sent back for rework (by event date in activity_log / card_completed_by)
  const verifiedRes = await db.query(
    `SELECT
       v.user_id,
       COUNT(DISTINCT v.card_id) AS verified_closed
     FROM (
       SELECT al.user_id, al.card_id
       FROM activity_log al
       JOIN cards c ON al.card_id = c.id
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
       WHERE b.workspace_id IN (?)
         AND b.id IN (?)
         AND c.is_archived = 0
         AND al.action_type = 'moved_card'
         AND al.user_id IS NOT NULL
         AND ${sqlIsDoneListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
         AND NOT EXISTS (
           SELECT 1 FROM card_completed_by ccb
           WHERE ccb.card_id = c.id AND ccb.user_id = al.user_id
         )
         ${actTimeClause}
       UNION
       SELECT ccb.recorded_by_user_id AS user_id, ccb.card_id
       FROM card_completed_by ccb
       JOIN cards c ON ccb.card_id = c.id
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
       WHERE b.workspace_id IN (?)
         AND b.id IN (?)
         AND c.is_archived = 0
         AND ccb.recorded_by_user_id IS NOT NULL
         AND ccb.recorded_by_user_id != ccb.user_id
         AND NOT EXISTS (
           SELECT 1 FROM card_completed_by ccb_self
           WHERE ccb_self.card_id = c.id AND ccb_self.user_id = ccb.recorded_by_user_id
         )
         ${ccbTimeClause}
     ) v
     GROUP BY v.user_id`,
    [activeWsIds, targetBoardIds, activeWsIds, targetBoardIds]
  );

  const sentBackRes = await db.query(
    `SELECT
       al.user_id,
       COUNT(*) AS sent_back
     FROM activity_log al
     JOIN cards c ON al.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND al.action_type = 'moved_card'
       AND al.user_id IS NOT NULL
       AND ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.from'))")}
       AND NOT ${sqlIsDoneListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
       AND NOT ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
       ${actTimeClause}
     GROUP BY al.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // 9. Quality Period Metrics: Avg review time (hours between entering Review and person's move out of Review)
  const reviewTimeRes = await db.query(
    `SELECT
       al.user_id,
       COUNT(*) AS review_count,
       AVG(
         GREATEST(
           0,
           TIMESTAMPDIFF(
             SECOND,
             COALESCE(
               (
                 SELECT MAX(al_in.created_at)
                 FROM activity_log al_in
                 WHERE al_in.card_id = al.card_id
                   AND al_in.action_type = 'moved_card'
                   AND al_in.created_at < al.created_at
                   AND ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al_in.meta_json, '$.to'))")}
               ),
               c.review_at
             ),
             al.created_at
           )
         ) / 3600.0
       ) AS avg_review_hours
     FROM activity_log al
     JOIN cards c ON al.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND al.action_type = 'moved_card'
       AND al.user_id IS NOT NULL
       AND ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.from'))")}
       AND NOT ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
       AND COALESCE(
         (
           SELECT MAX(al_in.created_at)
           FROM activity_log al_in
           WHERE al_in.card_id = al.card_id
             AND al_in.action_type = 'moved_card'
             AND al_in.created_at < al.created_at
             AND ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al_in.meta_json, '$.to'))")}
         ),
         c.review_at
       ) IS NOT NULL
       ${actTimeClause}
     GROUP BY al.user_id`,
    [activeWsIds, targetBoardIds]
  );

  // Index results by user_id
  const toMap = (rows, key = 'user_id') => {
    const m = new Map();
    rows.forEach((r) => m.set(Number(r[key]), r));
    return m;
  };

  const snapshotMap = toMap(snapshotRes);
  const deliveryMap = toMap(deliveryPeriodRes);
  const selfAssignedMap = toMap(selfAssignedRes);
  const raisedMap = toMap(raisedRes);
  const waitingOthersMap = toMap(waitingOthersRes);
  const waitingReviewMap = toMap(waitingReviewAlertRes);
  const verifiedMap = toMap(verifiedRes);
  const sentBackMap = toMap(sentBackRes);
  const reviewTimeMap = toMap(reviewTimeRes);

  // Compute team median review hours from qualifying reviewers (>= minReviewsForAvg)
  const qualifyingReviewAvgs = [];
  reviewTimeRes.forEach((r) => {
    if (Number(r.review_count || 0) >= TEAM_CONTRIBUTION_THRESHOLDS.minReviewsForAvg && r.avg_review_hours !== null) {
      qualifyingReviewAvgs.push(Number(r.avg_review_hours));
    }
  });
  const teamMedianReviewHours = computeMedian(qualifyingReviewAvgs);

  const members = rosterRes.map((m) => {
    const uid = Number(m.id);
    const snap = snapshotMap.get(uid) || {};
    const deliv = deliveryMap.get(uid) || {};
    const selfA = selfAssignedMap.get(uid) || {};
    const raised = raisedMap.get(uid) || {};
    const waitO = waitingOthersMap.get(uid) || {};
    const waitR = waitingReviewMap.get(uid) || {};
    const ver = verifiedMap.get(uid) || {};
    const sb = sentBackMap.get(uid) || {};
    const rt = reviewTimeMap.get(uid) || {};

    const openNow = Number(snap.open_now || 0);
    const overdueNow = Number(snap.overdue_now || 0);
    const doneInPeriod = Number(deliv.done_in_period || 0);
    const onTimeQualifying = Number(deliv.on_time_qualifying || 0);
    const onTimeCount = Number(deliv.on_time_count || 0);
    const onTimePct = onTimeQualifying >= TEAM_CONTRIBUTION_THRESHOLDS.minQualifyingForOnTime
      ? Math.round((onTimeCount / onTimeQualifying) * 100)
      : null;

    const cardsRaised = Number(raised.cards_raised || 0);
    const verifiedClosed = Number(ver.verified_closed || 0);
    const sentBack = Number(sb.sent_back || 0);
    const waitingOnOthers = Number(waitO.waiting_on_others || 0);
    const waitingInReviewOver3d = Number(waitR.waiting_in_review_over_3d || 0);
    const reviewCount = Number(rt.review_count || 0);
    const avgReviewHours = reviewCount >= TEAM_CONTRIBUTION_THRESHOLDS.minReviewsForAvg && rt.avg_review_hours !== null
      ? Math.round(Number(rt.avg_review_hours) * 10) / 10
      : null;

    const deliveryActivity = doneInPeriod + openNow;
    const qualityActivity = cardsRaised + verifiedClosed + sentBack;

    let lane = 'no_activity';
    let secondaryChip = null;

    if (deliveryActivity === 0 && qualityActivity === 0) {
      lane = 'no_activity';
    } else if (deliveryActivity >= qualityActivity) {
      lane = 'delivery';
      if (qualityActivity > 0) secondaryChip = 'Also raises cards';
    } else {
      lane = 'quality';
      if (deliveryActivity > 0) secondaryChip = 'Also owns cards';
    }

    let statusCode = 'on_track';
    let statusLabel = 'On track';
    let statusReason = 'Work is moving smoothly in this period';

    if (lane === 'no_activity') {
      statusCode = 'no_activity';
      statusLabel = 'No activity';
      statusReason = 'No recorded activity in this period';
    } else if (lane === 'delivery') {
      if (overdueNow > 0) {
        statusCode = 'needs_attention';
        statusLabel = 'Needs attention';
        statusReason = `${overdueNow} overdue card${overdueNow === 1 ? '' : 's'} open now`;
      } else if (
        onTimePct !== null &&
        onTimeQualifying >= TEAM_CONTRIBUTION_THRESHOLDS.onTimeMinCompleted &&
        onTimePct < TEAM_CONTRIBUTION_THRESHOLDS.onTimeMinPct
      ) {
        statusCode = 'needs_attention';
        statusLabel = 'Needs attention';
        statusReason = `On-time rate (${onTimePct}%) is below ${TEAM_CONTRIBUTION_THRESHOLDS.onTimeMinPct}% across ${onTimeQualifying} dated completions`;
      } else if (deliveryActivity <= TEAM_CONTRIBUTION_THRESHOLDS.lightPeriodMaxActivity && qualityActivity === 0) {
        statusCode = 'light_period';
        statusLabel = 'Light period';
        statusReason = 'Light delivery activity in this period';
      } else {
        statusCode = 'on_track';
        statusLabel = 'On track';
        statusReason = 'Open work is on schedule';
      }
    } else {
      if (waitingInReviewOver3d > 0) {
        statusCode = 'needs_attention';
        statusLabel = 'Needs attention';
        statusReason = `${waitingInReviewOver3d} card${waitingInReviewOver3d === 1 ? '' : 's'} waiting in Review over ${TEAM_CONTRIBUTION_THRESHOLDS.reviewWaitingDaysThreshold} days`;
      } else if (
        avgReviewHours !== null &&
        teamMedianReviewHours > 0 &&
        avgReviewHours >= Math.max(TEAM_CONTRIBUTION_THRESHOLDS.reviewTimeMinAlertHours, teamMedianReviewHours * TEAM_CONTRIBUTION_THRESHOLDS.reviewTimeMedianMultiplier)
      ) {
        statusCode = 'needs_attention';
        statusLabel = 'Needs attention';
        statusReason = `Average review time (${avgReviewHours}h) is well above team median (${Math.round(teamMedianReviewHours * 10) / 10}h)`;
      } else if (qualityActivity <= TEAM_CONTRIBUTION_THRESHOLDS.lightPeriodMaxActivity && deliveryActivity === 0) {
        statusCode = 'light_period';
        statusLabel = 'Light period';
        statusReason = 'Light quality & coordination activity in this period';
      } else {
        statusCode = 'on_track';
        statusLabel = 'On track';
        statusReason = 'Reviews and handoffs are moving smoothly';
      }
    }

    return {
      id: uid,
      name: m.name,
      email: m.email,
      avatar_url: m.avatar_url,
      role: m.role_name || 'Member',
      lane,
      secondary_chip: secondaryChip,
      status_code: statusCode,
      status_label: statusLabel,
      status_reason: statusReason,
      // Delivery metrics
      open_now: openNow,
      done_in_period: doneInPeriod,
      on_time_pct: onTimePct,
      on_time_qualifying: onTimeQualifying,
      overdue_now: overdueNow,
      // Quality & coordination metrics
      cards_raised: cardsRaised,
      verified_closed: verifiedClosed,
      sent_back: sentBack,
      waiting_on_others: waitingOnOthers,
      avg_review_hours: avgReviewHours,
      review_count: reviewCount,
      waiting_in_review_over_3d: waitingInReviewOver3d,
      // Context
      self_assigned_in_period: Number(selfA.self_assigned_in_period || 0)
    };
  });

  return {
    members,
    meta: {
      thresholds: TEAM_CONTRIBUTION_THRESHOLDS,
      team_median_review_hours: Math.round(teamMedianReviewHours * 10) / 10
    }
  };
}

/**
 * Lazy-loaded, paginated card lists for a single member's detail drawer.
 */
async function getMemberContributionDetails(db, {
  targetUserId,
  activeWsIds,
  allowedBoardIds,
  boardId = null,
  timeframe = 'all',
  limit = 25,
  offset = 0
}) {
  const targetBoardIds = boardId ? [Number(boardId)] : allowedBoardIds.map(Number);
  const safeLimit = Math.min(100, Math.max(1, Number(limit) || 25));
  const safeOffset = Math.max(0, Number(offset) || 0);
  const completedAtExpr = 'COALESCE(c.completed_at, c.created_at)';
  const doneTimeClause = getEventTimeframeClause(completedAtExpr, timeframe);
  const raisedTimeClause = getEventTimeframeClause('ra.event_at', timeframe);
  const actTimeClause = getEventTimeframeClause('al.created_at', timeframe);

  // Owned cards: either currently open OR completed in period (by this user)
  const ownedCards = await db.query(
    `SELECT DISTINCT
       c.id,
       c.title,
       c.due_date,
       c.is_complete,
       c.is_archived,
       c.created_at,
       ${completedAtExpr} AS completed_at,
       l.name AS list_name,
       l.is_done_list,
       b.id AS board_id,
       b.name AS board_name,
       w.id AS workspace_id,
       w.name AS workspace_name,
       CASE WHEN ${sqlIsDone('c', 'l')} THEN 1 ELSE 0 END AS is_done,
       CASE WHEN c.is_archived = 0 AND ${sqlIsNotDone('c', 'l')} AND c.due_date IS NOT NULL AND c.due_date < NOW() THEN 1 ELSE 0 END AS is_overdue,
       TIMESTAMPDIFF(DAY, c.created_at, NOW()) AS age_days
     FROM cards c
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     JOIN workspaces w ON b.workspace_id = w.id
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
       AND c.is_archived = 0
       AND (
         (
           EXISTS (SELECT 1 FROM card_members cm WHERE cm.card_id = c.id AND cm.user_id = ?)
           AND ${sqlIsNotDone('c', 'l')}
         )
         OR (
           ${sqlIsDone('c', 'l')}
           AND (
             EXISTS (SELECT 1 FROM card_completed_by ccb WHERE ccb.card_id = c.id AND ccb.user_id = ?)
             OR (
               NOT EXISTS (SELECT 1 FROM card_completed_by ccb2 WHERE ccb2.card_id = c.id)
               AND EXISTS (SELECT 1 FROM card_members cm2 WHERE cm2.card_id = c.id AND cm2.user_id = ?)
               AND (c.completed_by = ? OR c.completed_by IS NULL)
             )
           )
           ${doneTimeClause}
         )
       )
     ORDER BY is_overdue DESC, is_done ASC, c.due_date ASC, c.id DESC
     LIMIT ? OFFSET ?`,
    [activeWsIds, targetBoardIds, targetUserId, targetUserId, targetUserId, targetUserId, safeLimit, safeOffset]
  );

  // Quality & coordination cards: raised for others, verified/closed, or sent back (plus archived-as-invalid shown separately)
  const qualityCards = await db.query(
    `SELECT
       c.id,
       c.title,
       c.due_date,
       c.is_archived,
       c.created_at,
       l.name AS list_name,
       l.is_done_list,
       b.id AS board_id,
       b.name AS board_name,
       w.id AS workspace_id,
       w.name AS workspace_name,
       MAX(q.kind) AS action_kind,
       MAX(q.event_at) AS event_at,
       TIMESTAMPDIFF(DAY, c.created_at, NOW()) AS age_days
     FROM (
       SELECT ra.card_id, 'raised' AS kind, ra.event_at
       FROM (
         SELECT ca.user_id, ca.card_id, COALESCE(ca.created_at, c_ref.created_at) AS event_at
         FROM card_assigners ca JOIN cards c_ref ON ca.card_id = c_ref.id
         WHERE ca.user_id = ?
         UNION ALL
         SELECT cm.assigned_by_user_id AS user_id, cm.card_id, c_ref.created_at AS event_at
         FROM card_members cm JOIN cards c_ref ON cm.card_id = c_ref.id
         WHERE cm.assigned_by_user_id = ?
         UNION ALL
         SELECT al.user_id, al.card_id, al.created_at AS event_at
         FROM activity_log al
         WHERE al.action_type = 'created_card' AND al.user_id = ? AND al.card_id IS NOT NULL
       ) ra
       WHERE EXISTS (SELECT 1 FROM card_members cm2 WHERE cm2.card_id = ra.card_id AND cm2.user_id != ?)
         ${raisedTimeClause}
       UNION ALL
       SELECT al.card_id, 'verified' AS kind, al.created_at AS event_at
       FROM activity_log al
       WHERE al.user_id = ? AND al.action_type = 'moved_card'
         AND ${sqlIsDoneListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
         AND NOT EXISTS (SELECT 1 FROM card_completed_by ccb WHERE ccb.card_id = al.card_id AND ccb.user_id = ?)
         ${actTimeClause}
       UNION ALL
       SELECT al.card_id, 'sent_back' AS kind, al.created_at AS event_at
       FROM activity_log al
       WHERE al.user_id = ? AND al.action_type = 'moved_card'
         AND ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.from'))")}
         AND NOT ${sqlIsDoneListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
         AND NOT ${sqlIsReviewListName("JSON_UNQUOTE(JSON_EXTRACT(al.meta_json, '$.to'))")}
         ${actTimeClause}
     ) q
     JOIN cards c ON q.card_id = c.id
     JOIN lists l ON c.list_id = l.id
     JOIN boards b ON l.board_id = b.id AND b.is_archived = 0
     JOIN workspaces w ON b.workspace_id = w.id
     WHERE b.workspace_id IN (?)
       AND b.id IN (?)
     GROUP BY c.id, c.title, c.due_date, c.is_archived, c.created_at, l.name, l.is_done_list, b.id, b.name, w.id, w.name
     ORDER BY c.is_archived ASC, event_at DESC, c.id DESC
     LIMIT ? OFFSET ?`,
    [
      targetUserId, targetUserId, targetUserId, targetUserId,
      targetUserId, targetUserId,
      targetUserId,
      activeWsIds, targetBoardIds, safeLimit, safeOffset
    ]
  );

  const mapCard = (row) => ({
    id: Number(row.id),
    title: row.title,
    due_date: row.due_date,
    is_archived: Boolean(row.is_archived),
    is_done: Boolean(row.is_done || row.is_done_list || classifyListStage(row.list_name, false, false) === 'done'),
    is_overdue: Boolean(row.is_overdue),
    stage: classifyListStage(row.list_name, Boolean(row.is_done || row.is_done_list), Boolean(row.is_archived)),
    list_name: row.list_name,
    board_id: Number(row.board_id),
    board_name: row.board_name,
    workspace_id: Number(row.workspace_id),
    workspace_name: row.workspace_name,
    age_days: Math.max(0, Number(row.age_days || 0)),
    action_kind: row.action_kind || null,
    event_at: row.event_at || row.completed_at || row.created_at
  });

  return {
    owned_cards: ownedCards.map(mapCard),
    quality_cards: qualityCards.map(mapCard),
    pagination: { limit: safeLimit, offset: safeOffset }
  };
}

module.exports = {
  DONE_LIST_NAMES,
  TEAM_CONTRIBUTION_THRESHOLDS,
  sqlIsDone,
  sqlIsNotDone,
  sqlIsDoneListName,
  sqlIsReviewListName,
  classifyListStage,
  getEventTimeframeClause,
  computeTeamContribution,
  getMemberContributionDetails
};
