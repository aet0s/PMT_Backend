// server/src/routes/notifications.js
// Complete notification REST API with cursor pagination, read-time authorization,
// summary aggregates, mutes, and preferences.

const express = require('express');
const { requireAuth } = require('../middleware/auth');
const { requirePermission } = require('../middleware/permissions');
const { getUserPreferences, updateUserPreferences } = require('../services/notificationPreferences');
const { NOTIFICATION_EVENTS } = require('../services/notificationEvents');

const router = express.Router();

/**
 * Constructs read-time SQL access condition:
 * Ensures user only sees notifications for workspaces and boards they currently have access to.
 * If user was removed from a board or workspace, their old notifications for that board/workspace
 * are automatically excluded from lists and aggregates.
 */
function getReadTimeAccessFilter(userId) {
  const clause = `(
    n.user_id = ?
    AND (
      n.workspace_id IS NULL
      OR EXISTS (
        SELECT 1 FROM workspace_members wm 
        WHERE wm.workspace_id = n.workspace_id AND wm.user_id = ?
      )
    )
    AND (
      n.board_id IS NULL
      OR EXISTS (
        SELECT 1 FROM boards b
        JOIN workspace_members wm ON b.workspace_id = wm.workspace_id AND wm.user_id = ?
        LEFT JOIN roles r ON wm.role_id = r.id
        LEFT JOIN board_members bm ON bm.board_id = b.id AND bm.user_id = ?
        WHERE b.id = n.board_id
          AND (
            (r.is_system = 1 AND (COALESCE(r.rank, 30) >= 80 OR r.is_editable = 0 OR r.rank = 20))
            OR EXISTS (
              SELECT 1 FROM role_permissions rp
              JOIN permissions p ON rp.permission_id = p.id
              WHERE rp.role_id = wm.role_id AND p.key IN ('workspace.edit_settings', 'workspace.delete', 'project.view')
            )
            OR bm.user_id IS NOT NULL
          )
      )
    )
  )`;
  const params = [userId, userId, userId, userId];
  return { clause, params };
}

// GET /api/notifications (cursor pagination; filters board, workspace, category, unread, mentions)
router.get('/', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '20', 10)));
  const beforeId = req.query.before_id ? Number(req.query.before_id) : null;
  const boardId = req.query.board_id ? Number(req.query.board_id) : null;
  const workspaceId = req.query.workspace_id ? Number(req.query.workspace_id) : null;
  const category = (req.query.category || '').trim();
  const unreadOnly = req.query.unread === 'true' || req.query.filter === 'unread';
  const mentionsOnly = req.query.mentions === 'true' || req.query.filter === 'mentions';
  const filter = (req.query.filter || 'all').trim().toLowerCase();
  const search = (req.query.search || '').trim();

  try {
    const accessFilter = getReadTimeAccessFilter(req.user.id);
    const whereClauses = [accessFilter.clause];
    const queryParams = [...accessFilter.params];

    if (beforeId) {
      whereClauses.push('n.id < ?');
      queryParams.push(beforeId);
    }

    if (boardId) {
      whereClauses.push('n.board_id = ?');
      queryParams.push(boardId);
    }

    if (workspaceId) {
      whereClauses.push('n.workspace_id = ?');
      queryParams.push(workspaceId);
    }

    if (unreadOnly) {
      whereClauses.push('n.is_read = 0');
    } else if (filter === 'read') {
      whereClauses.push('n.is_read = 1');
    }

    if (mentionsOnly) {
      whereClauses.push("(n.event_type = 'comment.mention' OR n.type = 'mention' OR n.priority = 1)");
    } else if (filter === 'cards') {
      whereClauses.push("(n.event_type LIKE 'card.%' OR n.type = 'card' OR (n.card_id IS NOT NULL AND n.event_type NOT LIKE 'comment.%' AND n.event_type NOT LIKE '%checklist%'))");
    } else if (filter === 'comments') {
      whereClauses.push("(n.event_type LIKE 'comment.%' OR n.type = 'comment')");
    } else if (filter === 'checklists') {
      whereClauses.push("(n.event_type LIKE '%checklist%' OR n.type LIKE '%checklist%')");
    } else if (filter === 'boards') {
      whereClauses.push("(n.event_type LIKE 'board.%' OR n.type = 'board' OR (n.board_id IS NOT NULL AND n.card_id IS NULL))");
    }

    if (category) {
      const matchingEvents = Object.entries(NOTIFICATION_EVENTS)
        .filter(([_, conf]) => conf.category.toLowerCase() === category.toLowerCase())
        .map(([k]) => k);
      if (matchingEvents.length > 0) {
        whereClauses.push('n.event_type IN (?)');
        queryParams.push(matchingEvents);
      }
    }

    if (search) {
      whereClauses.push('(n.message LIKE ? OR u.name LIKE ? OR c.title LIKE ? OR b.name LIKE ?)');
      const sParam = `%${search}%`;
      queryParams.push(sParam, sParam, sParam, sParam);
    }

    const whereSql = whereClauses.join(' AND ');
    const dataQueryParams = [...queryParams, Number(limit) + 1];

    const [countRows, rows] = await Promise.all([
      req.db.query(
        `SELECT COUNT(*) as total
         FROM notifications n
         LEFT JOIN users u ON n.actor_user_id = u.id
         LEFT JOIN cards c ON n.card_id = c.id
         LEFT JOIN boards b ON n.board_id = b.id
         LEFT JOIN workspaces w ON n.workspace_id = w.id
         WHERE ${whereSql}`,
        queryParams
      ),
      req.db.query(
        `SELECT n.id, n.user_id, n.type, n.event_type, n.card_id, n.board_id, n.workspace_id,
                n.actor_user_id, n.message, n.meta, n.priority, n.count, n.is_read, n.created_at,
                u.name as actor_name, c.title as card_title, b.name as board_name, w.name as workspace_name
         FROM notifications n
         LEFT JOIN users u ON n.actor_user_id = u.id
         LEFT JOIN cards c ON n.card_id = c.id
         LEFT JOIN boards b ON n.board_id = b.id
         LEFT JOIN workspaces w ON n.workspace_id = w.id
         WHERE ${whereSql}
         ORDER BY n.id DESC
         LIMIT ?`,
        dataQueryParams
      )
    ]);

    const hasMore = rows.length > limit;
    const notifications = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = notifications.length > 0 ? notifications[notifications.length - 1].id : null;

    // Parse meta JSON if present
    for (const notif of notifications) {
      if (notif.meta && typeof notif.meta === 'string') {
        try {
          notif.meta = JSON.parse(notif.meta);
        } catch (e) {}
      }
    }

    // Global unread count for badge
    const [unreadTotalRes] = await req.db.query(
      `SELECT COUNT(*) as count FROM notifications n WHERE ${accessFilter.clause} AND n.is_read = 0`,
      accessFilter.params
    );

    return res.json({
      notifications,
      total_count: Number(countRows[0]?.total || 0),
      unread_count: Number(unreadTotalRes?.count || 0),
      has_more: hasMore,
      next_cursor: hasMore ? nextCursor : null
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/notifications/mentions (Persistent mentioned cards backed by comment_mentions)
router.get('/mentions', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '20', 10)));
  const page = Math.max(1, parseInt(req.query.page || '1', 10));
  const offset = (page - 1) * limit;
  const boardId = req.query.board_id ? Number(req.query.board_id) : null;
  const workspaceId = req.query.workspace_id ? Number(req.query.workspace_id) : null;
  const search = (req.query.search || '').trim();
  const includeArchived = req.query.include_archived === 'true';

  try {
    const userId = req.user.id;
    const whereClauses = [
      'cm.mentioned_user_id = ?',
      'com.deleted_at IS NULL',
      'b.is_archived = 0',
      `EXISTS (
        SELECT 1 FROM workspace_members wm
        LEFT JOIN roles r ON wm.role_id = r.id
        LEFT JOIN board_members bm ON bm.board_id = b.id AND bm.user_id = ?
        WHERE wm.workspace_id = b.workspace_id
          AND wm.user_id = ?
          AND (
            (r.is_system = 1 AND (COALESCE(r.rank, 30) >= 80 OR r.is_editable = 0 OR r.rank = 20))
            OR EXISTS (
              SELECT 1 FROM role_permissions rp
              JOIN permissions p ON rp.permission_id = p.id
              WHERE rp.role_id = wm.role_id AND p.key IN ('workspace.edit_settings', 'workspace.delete', 'project.view')
            )
            OR bm.user_id IS NOT NULL
          )
      )`
    ];
    const queryParams = [userId, userId, userId];

    if (!includeArchived) {
      whereClauses.push('c.is_archived = 0');
    }
    if (boardId) {
      whereClauses.push('b.id = ?');
      queryParams.push(boardId);
    }
    if (workspaceId) {
      whereClauses.push('b.workspace_id = ?');
      queryParams.push(workspaceId);
    }
    if (search) {
      whereClauses.push('(c.title LIKE ? OR com.body LIKE ? OR u.name LIKE ? OR b.name LIKE ?)');
      const sParam = `%${search}%`;
      queryParams.push(sParam, sParam, sParam, sParam);
    }

    const whereSql = whereClauses.join(' AND ');

    const [countRows, groupedRows] = await Promise.all([
      req.db.query(
        `SELECT COUNT(DISTINCT c.id) AS total
         FROM comment_mentions cm
         JOIN comments com ON cm.comment_id = com.id
         JOIN cards c ON com.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         JOIN boards b ON l.board_id = b.id
         LEFT JOIN users u ON com.user_id = u.id
         WHERE ${whereSql}`,
        queryParams
      ),
      req.db.query(
        `SELECT
           c.id AS card_id,
           MAX(cm.id) AS latest_mention_id,
           MAX(cm.created_at) AS latest_mention_at,
           COUNT(*) AS mention_count
         FROM comment_mentions cm
         JOIN comments com ON cm.comment_id = com.id
         JOIN cards c ON com.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         JOIN boards b ON l.board_id = b.id
         LEFT JOIN users u ON com.user_id = u.id
         WHERE ${whereSql}
         GROUP BY c.id
         ORDER BY latest_mention_at DESC, card_id DESC
         LIMIT ? OFFSET ?`,
        [...queryParams, limit + 1, offset]
      )
    ]);

    const hasMore = groupedRows.length > limit;
    const pageGroups = hasMore ? groupedRows.slice(0, limit) : groupedRows;

    let mentions = [];
    if (pageGroups.length > 0) {
      const latestMentionIds = pageGroups.map((r) => r.latest_mention_id);
      const groupMetaMap = new Map(pageGroups.map((r) => [Number(r.card_id), r]));

      const detailRows = await req.db.query(
        `SELECT
           cm.id AS mention_id,
           cm.created_at AS mentioned_at,
           com.id AS comment_id,
           com.root_comment_id,
           com.body AS comment_body,
           com.user_id AS actor_user_id,
           u.name AS actor_name,
           u.avatar_url AS actor_avatar,
           c.id AS card_id,
           c.title AS card_title,
           c.is_complete AS card_completed,
           c.is_archived AS card_archived,
           l.id AS list_id,
           l.name AS list_name,
           b.id AS board_id,
           b.name AS board_name,
           w.id AS workspace_id,
           w.name AS workspace_name,
           EXISTS (
             SELECT 1 FROM notifications n
             WHERE n.user_id = ?
               AND n.card_id = c.id
               AND n.is_read = 0
               AND (n.event_type = 'comment.mention' OR n.type = 'mention')
           ) AS has_unread_notification
         FROM comment_mentions cm
         JOIN comments com ON cm.comment_id = com.id
         JOIN cards c ON com.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         JOIN boards b ON l.board_id = b.id
         JOIN workspaces w ON b.workspace_id = w.id
         LEFT JOIN users u ON com.user_id = u.id
         WHERE cm.id IN (?)`,
        [userId, latestMentionIds]
      );

      const detailByCardId = new Map(detailRows.map((row) => [Number(row.card_id), row]));
      mentions = pageGroups
        .map((g) => {
          const d = detailByCardId.get(Number(g.card_id));
          if (!d) return null;
          return {
            ...d,
            mention_count: Number(g.mention_count || 1),
            latest_mention_at: g.latest_mention_at || d.mentioned_at,
            has_unread_notification: Boolean(d.has_unread_notification)
          };
        })
        .filter(Boolean);
    }

    return res.json({
      mentions,
      total_count: Number(countRows[0]?.total || 0),
      has_more: hasMore
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/notifications/summary ({ unread_total, per_board, per_workspace })
router.get('/summary', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  try {
    const accessFilter = getReadTimeAccessFilter(req.user.id);

    // Total unread
    const [totalRes] = await req.db.query(
      `SELECT COUNT(*) as count FROM notifications n WHERE ${accessFilter.clause} AND n.is_read = 0`,
      accessFilter.params
    );
    const unreadTotal = Number(totalRes?.count || 0);

    // Per-board unread breakdown
    const boardRows = await req.db.query(
      `SELECT n.board_id, COUNT(*) as count
       FROM notifications n
       WHERE ${accessFilter.clause} AND n.is_read = 0 AND n.board_id IS NOT NULL
       GROUP BY n.board_id`,
      accessFilter.params
    );
    const perBoard = {};
    for (const r of boardRows) {
      perBoard[r.board_id] = Number(r.count);
    }

    // Per-workspace unread breakdown
    const wsRows = await req.db.query(
      `SELECT n.workspace_id, COUNT(*) as count
       FROM notifications n
       WHERE ${accessFilter.clause} AND n.is_read = 0 AND n.workspace_id IS NOT NULL
       GROUP BY n.workspace_id`,
      accessFilter.params
    );
    const perWorkspace = {};
    for (const r of wsRows) {
      perWorkspace[r.workspace_id] = Number(r.count);
    }

    // Per-card unread breakdown
    const cardRows = await req.db.query(
      `SELECT n.card_id, COUNT(*) as count
       FROM notifications n
       WHERE ${accessFilter.clause} AND n.is_read = 0 AND n.card_id IS NOT NULL
       GROUP BY n.card_id`,
      accessFilter.params
    );
    const perCard = {};
    for (const r of cardRows) {
      perCard[r.card_id] = Number(r.count);
    }

    return res.json({
      unread_total: unreadTotal,
      per_board: perBoard,
      by_board: perBoard,
      per_workspace: perWorkspace,
      per_card: perCard,
      by_card: perCard
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/notifications/unread-count (legacy badge endpoint)
router.get('/unread-count', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  try {
    const accessFilter = getReadTimeAccessFilter(req.user.id);
    const [countRes] = await req.db.query(
      `SELECT COUNT(*) as count FROM notifications n WHERE ${accessFilter.clause} AND n.is_read = 0`,
      accessFilter.params
    );
    return res.json({ unread_count: Number(countRes?.count || 0) });
  } catch (err) {
    next(err);
  }
});

// GET /api/notifications/preferences
router.get('/preferences', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  try {
    const categories = await getUserPreferences(req.user.id, req.db);

    // Fetch user settings (mode: all | only_mine, play_sound: 0 | 1, push_show_details: 0 | 1)
    let mode = 'all';
    let playSound = true;
    let pushShowDetails = true;
    try {
      const [uSet] = await req.db.query('SELECT mode, play_sound, push_show_details FROM notification_user_settings WHERE user_id = ?', [req.user.id]);
      if (uSet?.mode) mode = uSet.mode;
      if (uSet && uSet.play_sound !== null && uSet.play_sound !== undefined) {
        playSound = Boolean(uSet.play_sound);
      }
      if (uSet && uSet.push_show_details !== null && uSet.push_show_details !== undefined) {
        pushShowDetails = Boolean(uSet.push_show_details);
      }
    } catch (e) {}

    // Fetch per-workspace all-boards flags
    const workspaceSettings = {};
    try {
      const wsRows = await req.db.query(
        'SELECT workspace_id, notify_all_boards FROM notification_workspace_settings WHERE user_id = ?',
        [req.user.id]
      );
      for (const r of wsRows) {
        workspaceSettings[r.workspace_id] = { notify_all_boards: Boolean(r.notify_all_boards) };
      }
    } catch (e) {}

    return res.json({
      preferences: categories,
      mode,
      play_sound: playSound,
      sound_effects: playSound,
      push_show_details: pushShowDetails,
      workspace_settings: workspaceSettings
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/preferences
router.patch('/preferences', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const { updates, mode, play_sound, sound_effects, push_show_details, workspace_id, notify_all_boards } = req.body;
  try {
    if (Array.isArray(updates) && updates.length > 0) {
      await updateUserPreferences(req.user.id, updates, req.db);
    }

    const soundVal = play_sound !== undefined ? play_sound : sound_effects;
    if ((mode && ['all', 'only_mine'].includes(mode)) || soundVal !== undefined || push_show_details !== undefined) {
      try {
        const m = (mode && ['all', 'only_mine'].includes(mode)) ? mode : 'all';
        const ps = soundVal !== undefined ? (soundVal ? 1 : 0) : 1;
        const psd = push_show_details !== undefined ? (push_show_details ? 1 : 0) : 1;
        await req.db.execute(
          `INSERT INTO notification_user_settings (user_id, mode, play_sound, push_show_details)
           VALUES (?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             ${mode ? 'mode = VALUES(mode),' : ''}
             ${soundVal !== undefined ? 'play_sound = VALUES(play_sound),' : ''}
             ${push_show_details !== undefined ? 'push_show_details = VALUES(push_show_details),' : ''}
             user_id = VALUES(user_id)`,
          [req.user.id, m, ps, psd]
        );
      } catch (e) {}
    }

    if (workspace_id !== undefined && notify_all_boards !== undefined) {
      try {
        await req.db.execute(
          `INSERT INTO notification_workspace_settings (user_id, workspace_id, notify_all_boards)
           VALUES (?, ?, ?)
           ON DUPLICATE KEY UPDATE notify_all_boards = VALUES(notify_all_boards)`,
          [req.user.id, Number(workspace_id), notify_all_boards ? 1 : 0]
        );
      } catch (e) {}
    }

    const categories = await getUserPreferences(req.user.id, req.db);
    return res.json({
      message: 'Notification preferences updated successfully',
      preferences: categories,
      play_sound: soundVal !== undefined ? Boolean(soundVal) : undefined,
      sound_effects: soundVal !== undefined ? Boolean(soundVal) : undefined,
      push_show_details: push_show_details !== undefined ? Boolean(push_show_details) : undefined
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/notifications/mutes (List active mutes)
router.get('/mutes', requireAuth, requirePermission('notification.view_own'), async (req, res, next) => {
  try {
    const rows = await req.db.query(
      'SELECT board_id, card_id FROM notification_mutes WHERE user_id = ?',
      [req.user.id]
    );
    const boardIds = rows.map((r) => r.board_id).filter(Boolean);
    const cardIds = rows.map((r) => r.card_id).filter(Boolean);

    return res.json({
      muted_boards: boardIds,
      muted_cards: cardIds
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/notifications/mute
router.post('/mute', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const { board_id, card_id } = req.body;
  if (!board_id && !card_id) {
    return res.status(400).json({ error: { message: 'Must specify board_id or card_id to mute', code: 'BAD_REQUEST' } });
  }

  try {
    await req.db.execute(
      `INSERT IGNORE INTO notification_mutes (user_id, board_id, card_id)
       VALUES (?, ?, ?)`,
      [req.user.id, board_id ? Number(board_id) : null, card_id ? Number(card_id) : null]
    );

    return res.json({ ok: true, message: 'Notifications muted' });
  } catch (err) {
    next(err);
  }
});

// POST /api/notifications/unmute
router.post('/unmute', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const { board_id, card_id } = req.body;
  if (!board_id && !card_id) {
    return res.status(400).json({ error: { message: 'Must specify board_id or card_id to unmute', code: 'BAD_REQUEST' } });
  }

  try {
    if (board_id) {
      await req.db.execute(
        'DELETE FROM notification_mutes WHERE user_id = ? AND board_id = ?',
        [req.user.id, Number(board_id)]
      );
    }
    if (card_id) {
      await req.db.execute(
        'DELETE FROM notification_mutes WHERE user_id = ? AND card_id = ?',
        [req.user.id, Number(card_id)]
      );
    }

    return res.json({ ok: true, message: 'Notifications unmuted' });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/:id/read
router.patch('/:id/read', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const notificationId = Number(req.params.id);

  try {
    const result = await req.db.execute(
      'UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?',
      [notificationId, req.user.id]
    );

    if (!result || result.affectedRows === 0) {
      return res.status(404).json({ error: { message: 'Notification not found', code: 'NOT_FOUND' } });
    }

    return res.json({ message: 'Notification marked as read' });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/:id/unread
router.patch('/:id/unread', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const notificationId = Number(req.params.id);

  try {
    const result = await req.db.execute(
      'UPDATE notifications SET is_read = 0 WHERE id = ? AND user_id = ?',
      [notificationId, req.user.id]
    );

    if (!result || result.affectedRows === 0) {
      return res.status(404).json({ error: { message: 'Notification not found', code: 'NOT_FOUND' } });
    }

    return res.json({ message: 'Notification marked as unread' });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/read-all (marks all read, or per-board read)
router.patch('/read-all', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const boardId = req.body.board_id || req.query.board_id ? Number(req.body.board_id || req.query.board_id) : null;

  try {
    const accessFilter = getReadTimeAccessFilter(req.user.id);
    let sql = `UPDATE notifications n SET n.is_read = 1 WHERE ${accessFilter.clause} AND n.is_read = 0`;
    const params = [...accessFilter.params];

    const { userHasPermission } = require('../middleware/permissions');

    if (boardId) {
      const bRows = await req.db.query('SELECT workspace_id FROM boards WHERE id = ?', [boardId]);
      if (bRows.length === 0) {
        return res.status(404).json({ error: { message: 'Board not found', code: 'NOT_FOUND' } });
      }
      const canView = await userHasPermission(req.user.id, bRows[0].workspace_id, 'project.view', req.db, boardId);
      if (!canView) {
        return res.status(403).json({ error: { message: 'Access denied: You do not have permission to view this board', code: 'FORBIDDEN' } });
      }
      sql += ' AND n.board_id = ?';
      params.push(boardId);
    }

    await req.db.execute(sql, params);

    return res.json({ message: boardId ? 'Board notifications marked as read' : 'All notifications marked as read' });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/board/:id/read-all (client alias)
router.patch('/board/:id/read-all', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const boardId = Number(req.params.id);

  try {
    const { userHasPermission } = require('../middleware/permissions');
    const bRows = await req.db.query('SELECT workspace_id FROM boards WHERE id = ?', [boardId]);
    if (bRows.length === 0) {
      return res.status(404).json({ error: { message: 'Board not found', code: 'NOT_FOUND' } });
    }
    const canView = await userHasPermission(req.user.id, bRows[0].workspace_id, 'project.view', req.db, boardId);
    if (!canView) {
      return res.status(403).json({ error: { message: 'Access denied: You do not have permission to view this board', code: 'FORBIDDEN' } });
    }

    const accessFilter = getReadTimeAccessFilter(req.user.id);
    let sql = `UPDATE notifications n SET n.is_read = 1 WHERE ${accessFilter.clause} AND n.is_read = 0 AND n.board_id = ?`;
    const params = [...accessFilter.params, boardId];

    await req.db.execute(sql, params);

    return res.json({ message: 'Board notifications marked as read' });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/notifications/card/:id/read-all (Mark all unread notifications for a card as read)
router.patch('/card/:id/read-all', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  if (!cardId || isNaN(cardId)) {
    return res.status(400).json({ error: { message: 'Invalid card ID', code: 'BAD_REQUEST' } });
  }

  try {
    const { userHasPermission } = require('../middleware/permissions');
    const cRows = await req.db.query(
      `SELECT c.id, l.board_id, b.workspace_id
       FROM cards c
       JOIN lists l ON c.list_id = l.id
       JOIN boards b ON l.board_id = b.id
       WHERE c.id = ?`,
      [cardId]
    );
    if (cRows.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const canView = await userHasPermission(req.user.id, cRows[0].workspace_id, 'task.view', req.db, cRows[0].board_id);
    if (!canView) {
      return res.status(403).json({ error: { message: 'Access denied: You do not have permission to view this card', code: 'FORBIDDEN' } });
    }

    const accessFilter = getReadTimeAccessFilter(req.user.id);
    const sql = `UPDATE notifications n SET n.is_read = 1 WHERE ${accessFilter.clause} AND n.is_read = 0 AND n.card_id = ?`;
    await req.db.execute(sql, [...accessFilter.params, cardId]);

    return res.json({ message: 'Card notifications marked as read', card_id: cardId, board_id: cRows[0].board_id });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/notifications/:id (Delete single notification)
router.delete('/:id', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  const notificationId = Number(req.params.id);

  try {
    const result = await req.db.execute(
      'DELETE FROM notifications WHERE id = ? AND user_id = ?',
      [notificationId, req.user.id]
    );

    if (!result || result.affectedRows === 0) {
      return res.status(404).json({ error: { message: 'Notification not found', code: 'NOT_FOUND' } });
    }

    return res.json({ message: 'Notification deleted' });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/notifications/clear/read (Clear all read notifications)
router.delete('/clear/read', requireAuth, requirePermission('notification.manage_own'), async (req, res, next) => {
  try {
    const accessFilter = getReadTimeAccessFilter(req.user.id);
    const delRes = await req.db.execute(
      `DELETE n FROM notifications n WHERE ${accessFilter.clause} AND n.is_read = 1`,
      accessFilter.params
    );

    return res.json({ message: 'Read notifications cleared', count: delRes.affectedRows });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
