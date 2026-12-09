const commentService = require('../services/commentService');
const express = require('express');
const { z } = require('zod');
const sanitizeHtml = require('sanitize-html');
const { getDevSingleDb } = require('../services/tenantPools');
const { requireAuth } = require('../middleware/auth');
const validate = require('../middleware/validate');
const upload = require('../middleware/upload');
const localStorage = require('../storage');
const { broadcastBoardEvent, broadcastWorkspaceEvent, sendUserEvent } = require('../socket');
const { notifyOnComment, notifyOnAssignment } = require('../services/notificationService');
const { notify } = require('../services/notify');
const { processOutbox } = require('../services/notificationOutbox');
const crypto = require('crypto');
const { requirePermission, requirePermissionForBody, userHasPermission, getUserPermissions, getActiveDb } = require('../middleware/permissions');
const { sanitizePlain } = require('../utils/sanitizer');
const { logActivity } = require('../utils/activity');
const { isCompanyOwner } = require('../utils/syncCompanyOwners');
const auditService = require('../services/audit');
const {
  evaluateTransitionDelay,
  getWorkspaceCalendarConfig,
  getWorkspaceNowParts
} = require('../services/dailyTrackerService');

const router = express.Router();

/**
 * Classifies a board list into one of the 4 workflow stages:
 * 'todo' | 'in_progress' | 'review' | 'done' | null
 */
function classifyListStage(list) {
  if (!list) return null;
  const name = String(list.name || '').trim().toLowerCase();
  if (['to do', 'todo', 'to-do', 'backlog'].includes(name)) return 'todo';
  if (['in progress', 'in-progress', 'doing', 'wip'].includes(name)) return 'in_progress';
  if (['review', 'in review', 'in-review', 'qa', 'test', 'testing'].includes(name) || /\b(review|qa|testing)\b/i.test(name)) return 'review';
  if (list.is_done_list || ['done', 'completed', 'finished', 'closed'].includes(name)) return 'done';
  return null;
}

function normalizeRoleRank(roleName, explicitRank = 30) {
  let rank = Number(explicitRank || 30);
  const norm = String(roleName || '').trim().toLowerCase();
  if (norm === 'owner' || norm === 'super admin') rank = 100;
  else if (norm === 'admin') rank = Math.max(rank, 80);
  else if (norm === 'project manager' || norm === 'project lead' || norm === 'pm') rank = Math.max(rank, 60);
  else if (norm === 'team lead' || norm === 'team leader' || norm === 'tl' || norm === 'lead') rank = Math.max(rank, 50);
  return rank;
}

async function getUserEffectiveRoleInfo(db, userId, workspaceId = null, boardId = null, tenant = null) {
  if (!userId) return { rank: 0, roleName: '', isOwner: false };

  const isOwner = await isCompanyOwner(db, userId);
  if (isOwner) return { rank: 100, roleName: 'Owner', isOwner: true };

  if (tenant && Number(tenant.owner_id) === Number(userId)) {
    return { rank: 100, roleName: 'Owner', isOwner: true };
  }

  let callerRank = 30;
  let callerRoleName = '';

  if (workspaceId) {
    const wsRows = await db.query(
      `SELECT wm.role_id, COALESCE(r.name, wm.role) as role_name, r.rank
       FROM workspace_members wm
       LEFT JOIN roles r ON wm.role_id = r.id OR (wm.role_id IS NULL AND wm.role = r.name)
       WHERE wm.workspace_id = ? AND wm.user_id = ?`,
      [workspaceId, userId]
    );
    if (wsRows.length > 0) {
      const wsRoleName = wsRows[0].role_name || '';
      callerRank = normalizeRoleRank(wsRoleName, wsRows[0].rank);
      callerRoleName = wsRoleName;
    }
  }

  if (boardId) {
    const boardMemberRows = await db.query(
      `SELECT bm.role_id, bm.role as bm_role, r.name as role_name, r.rank
       FROM board_members bm
       LEFT JOIN roles r ON bm.role_id = r.id OR (bm.role_id IS NULL AND bm.role = r.name)
       WHERE bm.board_id = ? AND bm.user_id = ?`,
      [boardId, userId]
    );
    if (boardMemberRows.length > 0) {
      const bRoleName = boardMemberRows[0].role_name || boardMemberRows[0].bm_role || '';
      const bRank = normalizeRoleRank(bRoleName, boardMemberRows[0].rank);
      if (bRank > callerRank) {
        callerRank = bRank;
        callerRoleName = bRoleName;
      }
    }
  }

  return { rank: callerRank, roleName: callerRoleName, isOwner: callerRank >= 100 };
}

async function checkIsManagerOrOwner(db, userId, workspaceId = null, boardId = null, tenant = null) {
  if (!userId) return false;
  const info = await getUserEffectiveRoleInfo(db, userId, workspaceId, boardId, tenant);
  if (info.isOwner) return true;
  const normalizedRole = String(info.roleName || '').trim().toLowerCase();
  return info.rank >= 50 || [
    'owner',
    'super admin',
    'admin',
    'project manager',
    'project lead',
    'pm',
    'team lead',
    'team leader',
    'tl',
    'lead'
  ].includes(normalizedRole);
}

function formatSqlDateTime(dateVal) {
  if (dateVal === null || dateVal === undefined || dateVal === '') return null;
  if (typeof dateVal === 'string') {
    const trimmed = dateVal.trim();
    const matchTime = trimmed.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2})?)/);
    if (matchTime) {
      const datePart = matchTime[1];
      const timePart = matchTime[2].length === 5 ? `${matchTime[2]}:00` : matchTime[2];
      return `${datePart} ${timePart}`;
    }
    const matchDate = trimmed.match(/^(\d{4}-\d{2}-\d{2})$/);
    if (matchDate) {
      return `${matchDate[1]} 23:59:59`;
    }
  }
  const d = new Date(dateVal);
  if (isNaN(d.getTime())) return null;

  const tz = process.env.APP_TIMEZONE || process.env.TZ || 'Asia/Kolkata';
  try {
    const formatter = new Intl.DateTimeFormat('en-CA', {
      timeZone: tz,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false
    });
    const parts = formatter.formatToParts(d);
    const getPart = (type) => parts.find((p) => p.type === type)?.value;
    return `${getPart('year')}-${getPart('month')}-${getPart('day')} ${getPart('hour')}:${getPart('minute')}:${getPart('second')}`;
  } catch (e) {
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }
}

function calculateWorkingDaysOpen(startDate, endDate = new Date(), workingDays = [1, 2, 3, 4, 5], holidays = []) {
  if (!startDate) return 0;
  const start = new Date(startDate);
  const end = new Date(endDate);
  if (isNaN(start.getTime()) || isNaN(end.getTime()) || start >= end) return 0;

  const holidaysSet = new Set(Array.isArray(holidays) ? holidays : []);
  let count = 0;
  const cur = new Date(start);
  cur.setUTCHours(0, 0, 0, 0);
  cur.setUTCDate(cur.getUTCDate() + 1);

  const target = new Date(end);
  target.setUTCHours(0, 0, 0, 0);

  while (cur <= target) {
    const jsDay = cur.getUTCDay();
    const isoDay = jsDay === 0 ? 7 : jsDay;
    const dateStr = cur.toISOString().slice(0, 10);
    if (workingDays.includes(isoDay) && !holidaysSet.has(dateStr)) {
      count++;
    }
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return count;
}

function detectListStage(listName) {
  if (!listName || typeof listName !== 'string') return null;
  const name = listName.toLowerCase().trim();
  if (name.includes('done') || name.includes('complete') || name.includes('finished') || name.includes('closed') || name.includes('resolved')) {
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
  return null;
}

const createCardSchema = z.object({
  list_id: z.number(),
  title: z.string().min(1, 'Card title is required').transform((v) => sanitizePlain(v)),
  description: z.string().optional(),
  position: z.number().optional(),
  start_date: z.string().nullable().optional(),
  due_date: z.string().nullable().optional()
});

const updateCardSchema = z.object({
  list_id: z.number().optional(),
  title: z.string().min(1).transform((v) => sanitizePlain(v)).optional(),
  description: z.string().optional(),
  position: z.number().optional(),
  start_date: z.string().nullable().optional(),
  due_date: z.string().nullable().optional(),
  is_complete: z.boolean().optional(),
  is_archived: z.boolean().optional(),
  completion_note: z.string().nullable().optional(),
  completion_evidence_url: z.string().nullable().optional(),
  completion_attachment_id: z.number().nullable().optional(),
  completed_by_user_ids: z.array(z.number().int().positive()).optional()
});

function sanitizeDescription(html) {
  if (!html) return '';
  return sanitizeHtml(html, {
    allowedTags: sanitizeHtml.defaults.allowedTags.concat([
      'img', 'h1', 'h2', 'h3', 'span', 'u', 's', 'strong', 'em', 'a', 'p', 'ul', 'ol', 'li', 'blockquote', 'code', 'pre', 'hr', 'br'
    ]),
    allowedAttributes: {
      ...sanitizeHtml.defaults.allowedAttributes,
      img: ['src', 'alt', 'title', 'width', 'height', 'class', 'style'],
      a: ['href', 'name', 'target', 'rel']
    },
    allowedSchemes: ['http', 'https', 'ftp', 'mailto', 'tel', 'data'],
    allowedSchemesByTag: {
      img: ['http', 'https', 'data']
    }
  });
}


// Helper to fetch full card with all nested relations
async function getFullCard(cardId, dbInstance = null) {
  const db = dbInstance || getDevSingleDb();
  try {
    const cardRes = await db.query('SELECT * FROM cards WHERE id = ?', [cardId]);
    if (cardRes.length === 0) return null;
    const card = cardRes[0];

    const labelsRes = await db.query(
      'SELECT l.* FROM labels l JOIN card_labels cl ON l.id = cl.label_id WHERE cl.card_id = ?',
      [cardId]
    );
    card.labels = labelsRes;

    const assignersRes = await db.query(
      'SELECT u.id, u.name, u.email, u.avatar_url FROM users u JOIN card_assigners ca ON u.id = ca.user_id WHERE ca.card_id = ? ORDER BY u.name ASC',
      [cardId]
    );
    card.assigners = assignersRes;

    const membersRes = await db.query(
      'SELECT u.id, u.name, u.email, u.avatar_url, cm.assigned_by_user_id FROM users u JOIN card_members cm ON u.id = cm.user_id WHERE cm.card_id = ? ORDER BY u.name ASC',
      [cardId]
    );
    card.members = membersRes;

    const checklistsRes = await db.query(
      'SELECT * FROM checklists WHERE card_id = ? ORDER BY id ASC',
      [cardId]
    );
    const checklists = checklistsRes;
    for (let chk of checklists) {
      const itemsRes = await db.query(
        'SELECT * FROM checklist_items WHERE checklist_id = ? ORDER BY position ASC, id ASC',
        [chk.id]
      );
      chk.items = itemsRes;
    }
    card.checklists = checklists;

    const commentsData = await commentService.getThreadedComments(db, cardId);
    card.comments = commentsData.comments;
    card.comments_count = commentsData.total_count;

    const attRes = await db.query(
      `SELECT a.*, u.name as uploader_name, u.avatar_url as uploader_avatar 
       FROM attachments a 
       LEFT JOIN users u ON a.uploaded_by_user_id = u.id 
       WHERE a.card_id = ? 
       ORDER BY a.created_at DESC`,
      [cardId]
    );
    card.attachments = attRes;

    try {
      const checkinsRes = await db.query(
        `SELECT ci.*, u.name as user_name, u.avatar_url 
         FROM check_ins ci 
         JOIN users u ON ci.user_id = u.id 
         WHERE ci.card_id = ? 
         ORDER BY ci.work_date DESC, ci.id DESC`,
        [cardId]
      );
      card.checkins = checkinsRes;
    } catch (ciErr) {
      card.checkins = [];
    }

    try {
      const boardRes = await db.query(
        'SELECT l.board_id, b.workspace_id FROM cards c JOIN lists l ON c.list_id = l.id JOIN boards b ON l.board_id = b.id WHERE c.id = ?',
        [cardId]
      );
      if (boardRes.length > 0) {
        const boardId = boardRes[0].board_id;
        card.board_id = boardId;
        card.workspace_id = boardRes[0].workspace_id;
        const countRes = await db.query(
          `SELECT COUNT(*) as task_num 
           FROM cards c2 
           JOIN lists l2 ON c2.list_id = l2.id 
           WHERE l2.board_id = ? 
             AND c2.is_archived = 0
             AND (c2.created_at < ? OR (c2.created_at = ? AND c2.id <= ?))`,
          [boardId, card.created_at, card.created_at, card.id]
        );
        card.task_number = Math.max(1, Number(countRes[0]?.task_num) || 1);
      } else {
        card.task_number = 1;
      }
    } catch (countErr) {
      card.task_number = 1;
    }

    try {
      const creatorRes = card.created_by
        ? await db.query('SELECT name FROM users WHERE id = ?', [card.created_by])
        : [];
      if (creatorRes.length > 0) {
        card.created_by_name = creatorRes[0].name;
      }
      const actRows = await db.query(
        `SELECT a.id, a.board_id, a.card_id, a.user_id, a.action_type, a.meta_json, a.created_at,
                u.name as user_name, u.avatar_url as user_avatar_url
         FROM activity_log a
         LEFT JOIN users u ON a.user_id = u.id
         WHERE a.card_id = ?
         ORDER BY a.created_at DESC, a.id DESC
         LIMIT 100`,
        [cardId]
      );
      card.activities = actRows;
    } catch (actErr) {
      card.activities = [];
    }

    return card;
  } catch (err) {
    console.error('Failed to fetch full card:', err);
    return null;
  }
}

// GET /api/cards/:id
router.get('/:id', requireAuth, requirePermission('task.view'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  if (isNaN(cardId)) return next();
  try {
    const card = await getFullCard(cardId, req.db);
    if (!card) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    return res.json({ card });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards
router.post('/', requireAuth, requirePermission('task.create'), validate(createCardSchema), async (req, res, next) => {
  let { list_id, title, description = '', position, due_date = null } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const listRes = await req.db.query('SELECT board_id, name, is_done_list FROM lists WHERE id = ?', [list_id]);
    if (listRes.length === 0) {
      return res.status(404).json({ error: { message: 'List not found', code: 'NOT_FOUND' } });
    }
    const boardId = listRes[0].board_id;
    const initialStage = classifyListStage(listRes[0]);

    if (position === undefined) {
      const maxPosRes = await req.db.query(
        'SELECT MAX(position) as max_pos FROM cards WHERE list_id = ?',
        [list_id]
      );
      const maxPos = maxPosRes[0]?.max_pos;
      position = maxPos ? Number(maxPos) + 1000.0 : 1000.0;
    }

    const now = new Date();
    const todayStr = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;

    let startStr = '';
    const rawStart = req.body.start_date !== undefined && req.body.start_date !== null && req.body.start_date !== ''
      ? req.body.start_date
      : todayStr; // In POST, start_date defaults to NOW() if not provided

    if (rawStart) {
      if (typeof rawStart === 'string' && /^\d{4}-\d{2}-\d{2}/.test(rawStart)) {
        startStr = rawStart.slice(0, 10);
      } else {
        const sd = new Date(rawStart);
        if (!isNaN(sd.getTime())) {
          startStr = `${sd.getFullYear()}-${String(sd.getMonth() + 1).padStart(2, '0')}-${String(sd.getDate()).padStart(2, '0')}`;
        }
      }
    }

    let dueStr = '';
    if (due_date !== undefined && due_date !== null && due_date !== '') {
      if (typeof due_date === 'string' && /^\d{4}-\d{2}-\d{2}/.test(due_date)) {
        dueStr = due_date.slice(0, 10);
      } else {
        const d = new Date(due_date);
        if (!isNaN(d.getTime())) {
          dueStr = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
        }
      }
    }

    if (dueStr) {
      const minDue = startStr || todayStr;
      if (dueStr < minDue) {
        return res.status(400).json({
          error: {
            message: startStr ? 'Due date cannot be before start date' : 'Due date cannot be in the past',
            code: 'BAD_REQUEST'
          }
        });
      }
    }

    if (startStr && dueStr && startStr > dueStr) {
      return res.status(400).json({ error: { message: 'Start date cannot be after due date', code: 'BAD_REQUEST' } });
    }

    const formattedDueDate = formatSqlDateTime(due_date);
    const formattedStartDate = formatSqlDateTime(req.body.start_date);
    const cleanDescription = sanitizeDescription(description);

    const cardExec = await req.db.execute(
      `INSERT INTO cards (
         list_id, title, description, position, start_date, due_date, created_by,
         todo_at, in_progress_at, review_at, is_complete, completed_at, completed_by
       ) VALUES (
         ?, ?, ?, ?, COALESCE(?, NOW()), ?, ?,
         IF(? IN ('todo', 'in_progress', 'review', 'done'), NOW(), NULL),
         IF(? IN ('in_progress', 'review', 'done'), NOW(), NULL),
         IF(? IN ('review', 'done'), NOW(), NULL),
         IF(? = 'done', 1, 0),
         IF(? = 'done', NOW(), NULL),
         IF(? = 'done', ?, NULL)
       )`,
      [
        list_id, title, cleanDescription, position, formattedStartDate, formattedDueDate, req.user.id,
        initialStage, initialStage, initialStage, initialStage, initialStage, initialStage, req.user.id
      ]
    );
    const cardId = cardExec.insertId;

    // Automatically set creator as default assigner
    await req.db.execute(
      'INSERT IGNORE INTO card_assigners (card_id, user_id) VALUES (?, ?)',
      [cardId, req.user.id]
    );

    const bRes = await req.db.query('SELECT name, workspace_id FROM boards WHERE id = ?', [boardId]);

    // Record default assigner audit & activity entry
    await auditService.record({
      action: 'card.assigner_added',
      category: 'card',
      entityType: 'card',
      entityId: cardId,
      entityLabel: title,
      workspaceId: bRes[0]?.workspace_id || null,
      boardId,
      cardId,
      actorUserId: req.user.id,
      targetUserId: req.user.id,
      targetUserName: req.user.name,
      outcome: 'success',
      severity: 'info',
      changes: [{ field: 'assigners', from: [], to: [{ id: req.user.id, name: req.user.name }] }],
      meta: { assigner_name: req.user.name, is_default: true, reason: 'creator_default_assigner' },
      activityAction: 'assigner_added',
      activityMeta: { assigner_name: req.user.name, before: [], after: [{ id: req.user.id, name: req.user.name }] },
      db: req.db
    });

    const [card] = await req.db.query('SELECT * FROM cards WHERE id = ?', [cardId]);

    await logActivity(boardId, card.id, req.user.id, 'created_card', { title: card.title }, req.db);
    await notify(
      {
        eventType: 'card.created',
        actorUserId: req.user.id,
        boardId,
        cardId: card.id,
        workspaceId: bRes[0]?.workspace_id || null,
        tenantId: req.tenant?.id || null,
        meta: { cardTitle: card.title, boardName: bRes[0]?.name || 'Board' }
      },
      req.db
    );

    const newCard = await getFullCard(card.id, req.db);

    broadcastBoardEvent(boardId, 'card:created', { card: newCard }, originId, req.tenant ? req.tenant.id : null);

    return res.status(201).json({ card: newCard });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/cards/:id
router.patch('/:id', requireAuth, requirePermissionForBody(async (req) => {
    const { list_id, title, description, position, start_date, due_date, is_complete, is_archived, priority } = req.body;
    const reqs = [];
    if (is_archived === true) reqs.push('task.archive');
    if (is_archived === false) reqs.push({ any: ['task.restore', 'archive.restore'] });
    if (list_id !== undefined || position !== undefined) reqs.push('task.move');
    if (priority !== undefined) reqs.push({ any: ['task.set_priority', 'task.edit'] });

    const isToggleCompleteOnly = is_complete !== undefined && title === undefined && description === undefined && start_date === undefined && due_date === undefined && req.body.cover_url === undefined && priority === undefined;
    if (isToggleCompleteOnly) {
      reqs.push({ any: ['task.complete', 'task.edit'] });
    } else if (title !== undefined || description !== undefined || start_date !== undefined || due_date !== undefined || req.body.cover_url !== undefined || (is_complete !== undefined && !isToggleCompleteOnly)) {
      reqs.push('task.edit');
    }

    if (reqs.length === 0) return 'task.edit';
    if (reqs.length === 1) return reqs[0];
    return { all: reqs };
  }),
  validate(updateCardSchema),
  async (req, res, next) => {
  const cardId = Number(req.params.id);
  if (isNaN(cardId)) return next();
  const { list_id, title, description, position, start_date, due_date, is_complete, is_archived } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const oldCardRes = await req.db.query(
      `SELECT c.*, l.board_id, l.name as list_name, l.is_archived as list_is_archived,
              b.name as board_name, b.workspace_id, b.is_archived as board_is_archived
       FROM cards c 
       JOIN lists l ON c.list_id = l.id 
       JOIN boards b ON l.board_id = b.id 
       WHERE c.id = ?`,
      [cardId]
    );

    if (oldCardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const oldCard = oldCardRes[0];

    // Prevent restoring a card into an archived board or archived list (otherwise it disappears from both Archive and active views)
    if (is_archived === false) {
      if (Boolean(oldCard.board_is_archived)) {
        return res.status(409).json({
          error: {
            message: 'Cannot restore card because its board is archived. Please restore the board first.',
            code: 'BOARD_ARCHIVED'
          }
        });
      }
      if (Boolean(oldCard.list_is_archived)) {
        return res.status(409).json({
          error: {
            message: 'Cannot restore card because its list is archived. Please restore the list first.',
            code: 'LIST_ARCHIVED'
          }
        });
      }
    }

    // Fetch caller's board or workspace role and authoritative Company Owner status
    const isTopLevel = await checkIsManagerOrOwner(req.db, req.user.id, oldCard.workspace_id, oldCard.board_id, req.tenant);

    const isCreator = Number(oldCard.created_by) === Number(req.user.id);

    // Card Archive & Restore enforcement:
    // Top-level roles (rank >= 50: Owner, Admin, Project Manager, Team Lead) can archive/restore any card.
    // Team Members and lower roles may ONLY archive/restore cards they created.
    if (is_archived === true && !isTopLevel && !isCreator) {
      return res.status(403).json({
        error: {
          message: 'Team members can only archive cards they created.',
          code: 'FORBIDDEN'
        }
      });
    }

    if (is_archived === false && !isTopLevel && !isCreator) {
      return res.status(403).json({
        error: {
          message: 'Team members can only restore cards they created.',
          code: 'FORBIDDEN'
        }
      });
    }

    // Permission enforcement for card edits:
    // Owner, Admin, Project Manager, Team Lead (rank >= 50) can modify any card.
    // Team Members and lower roles may only modify cards they created OR are assigned to.
    if (!isTopLevel) {
      const assigneeRows = await req.db.query(
        'SELECT 1 FROM card_members WHERE card_id = ? AND user_id = ? UNION SELECT 1 FROM card_assigners WHERE card_id = ? AND user_id = ?',
        [cardId, req.user.id, cardId, req.user.id]
      );
      const isAssigneeOrAssigner = Array.isArray(assigneeRows) && assigneeRows.length > 0;
      if (!isCreator && !isAssigneeOrAssigner) {
        return res.status(403).json({
          error: {
            message: 'Members can only edit cards they created, are assigned to, or are assigners of. You can only view and comment on other cards.',
            code: 'FORBIDDEN'
          }
        });
      }

      // Card completion enforcement: Only assigners or top-level roles (Owner, Admin, PM, TL) can mark a card as complete
      if (is_complete === true) {
        if (!isTopLevel) {
          const assignerRows = await req.db.query(
            'SELECT 1 FROM card_assigners WHERE card_id = ? AND user_id = ?',
            [cardId, req.user.id]
          );
          const isAssigner = Array.isArray(assignerRows) && assignerRows.length > 0;
          if (!isAssigner) {
            return res.status(403).json({
              error: {
                message: 'Cards can only be marked as completed by assigners.',
                code: 'FORBIDDEN'
              }
            });
          }
        }
      }
    }

    // Description edit enforcement:
    // Only card assigner(s) or roles strictly above the assigner's role can edit description.
    // Assignees (not assigners and not above assigner role) can only view description.
    if (description !== undefined && String(description || '') !== String(oldCard.description || '')) {
      const callerInfo = await getUserEffectiveRoleInfo(req.db, req.user.id, oldCard.workspace_id, oldCard.board_id, req.tenant);
      if (!callerInfo.isOwner) {
        const assignerRows = await req.db.query(
          'SELECT user_id FROM card_assigners WHERE card_id = ?',
          [cardId]
        );
        const assignerIds = (assignerRows || []).map((r) => Number(r.user_id)).filter(Boolean);
        const isCallerAssigner = assignerIds.includes(Number(req.user.id)) || (assignerIds.length === 0 && isCreator);
        if (!isCallerAssigner) {
          const referenceIds = assignerIds.length > 0
            ? assignerIds
            : (oldCard.created_by ? [Number(oldCard.created_by)] : []);
          let maxAssignerRank = 30;
          for (const aid of referenceIds) {
            const aInfo = await getUserEffectiveRoleInfo(req.db, aid, oldCard.workspace_id, oldCard.board_id, req.tenant);
            if (aInfo.rank > maxAssignerRank) maxAssignerRank = aInfo.rank;
          }
          if (callerInfo.rank <= maxAssignerRank) {
            return res.status(403).json({
              error: {
                message: 'Only card assigners or roles above the assigner can edit the description. Assignees can only view it.',
                code: 'FORBIDDEN'
              }
            });
          }
        }
      }
    }

    // Validate start_date and due_date logic
    const now = new Date();
    const todayStr = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`;

    const effectiveStartRaw = start_date !== undefined ? start_date : oldCard.start_date;
    const effectiveDueRaw = due_date !== undefined ? due_date : oldCard.due_date;

    let startStr = '';
    if (effectiveStartRaw) {
      if (typeof effectiveStartRaw === 'string' && /^\d{4}-\d{2}-\d{2}/.test(effectiveStartRaw)) {
        startStr = effectiveStartRaw.slice(0, 10);
      } else {
        const sd = new Date(effectiveStartRaw);
        if (!isNaN(sd.getTime())) {
          startStr = `${sd.getFullYear()}-${String(sd.getMonth() + 1).padStart(2, '0')}-${String(sd.getDate()).padStart(2, '0')}`;
        }
      }
    }

    let dueStr = '';
    if (effectiveDueRaw) {
      if (typeof effectiveDueRaw === 'string' && /^\d{4}-\d{2}-\d{2}/.test(effectiveDueRaw)) {
        dueStr = effectiveDueRaw.slice(0, 10);
      } else {
        const d = new Date(effectiveDueRaw);
        if (!isNaN(d.getTime())) {
          dueStr = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
        }
      }
    }

    if (dueStr) {
      if (startStr) {
        if (dueStr < startStr) {
          return res.status(400).json({ error: { message: 'Due date cannot be before start date', code: 'BAD_REQUEST' } });
        }
      } else {
        // No start date exists on the card or in this update
        if (dueStr < todayStr) {
          return res.status(400).json({
            error: { message: 'Due date cannot be in the past when no start date is set', code: 'BAD_REQUEST' }
          });
        }
      }
    }

    if (startStr && dueStr && startStr > dueStr) {
      return res.status(400).json({ error: { message: 'Start date cannot be after due date', code: 'BAD_REQUEST' } });
    }

    const updates = [];
    const values = [];

    if (list_id !== undefined) {
      updates.push('list_id = ?');
      values.push(list_id);
    }
    if (title !== undefined) {
      updates.push('title = ?');
      values.push(title);
    }
    if (description !== undefined) {
      const cleanDesc = sanitizeDescription(description);
      updates.push('description = ?');
      values.push(cleanDesc);
    }
    if (position !== undefined) {
      updates.push('position = ?');
      values.push(position);
    }
    if (start_date !== undefined) {
      const formattedStart = formatSqlDateTime(start_date);
      updates.push('start_date = ?');
      values.push(formattedStart);
    }
    if (due_date !== undefined) {
      const formattedDue = formatSqlDateTime(due_date);
      updates.push('due_date = ?');
      values.push(formattedDue);
    }
    let targetList = null;
    let isTargetDone = false;
    if (list_id !== undefined) {
      const tlRes = await req.db.query('SELECT * FROM lists WHERE id = ?', [list_id]);
      targetList = tlRes[0] || null;
      if (targetList) {
        const targetStage = classifyListStage(targetList);
        isTargetDone = targetStage === 'done' || ['archive', 'archived'].includes(String(targetList.name || '').trim().toLowerCase());
      }

      if (isTargetDone && Number(oldCard.list_id) !== Number(list_id)) {
        if (!isTopLevel) {
          const assignerRows = await req.db.query(
            'SELECT 1 FROM card_assigners WHERE card_id = ? AND user_id = ?',
            [cardId, req.user.id]
          );
          const isAssigner = Array.isArray(assignerRows) && assignerRows.length > 0;
          if (!isAssigner) {
            return res.status(403).json({
              error: {
                message: 'Cards can only be marked as completed by assigners.',
                code: 'FORBIDDEN'
              }
            });
          }
        }
      }

      // Stage timestamp tracking & strict backward-move reset rules
      if (targetList && Number(oldCard.list_id) !== Number(list_id)) {
        const targetStage = classifyListStage(targetList);
        const sourceStage = classifyListStage({ name: oldCard.list_name, is_done_list: oldCard.is_done_list });

        if (targetStage === 'todo') {
          updates.push('todo_at = NOW()');
          updates.push('in_progress_at = NULL');
          updates.push('review_at = NULL');
        } else if (targetStage === 'in_progress') {
          updates.push('todo_at = COALESCE(todo_at, created_at, NOW())');
          if (sourceStage === 'review' || sourceStage === 'done') {
            // Moving back from Review/Done to In Progress resets Review date
            updates.push('review_at = NULL');
            updates.push('in_progress_at = COALESCE(in_progress_at, NOW())');
          } else {
            updates.push('in_progress_at = NOW()');
          }
        } else if (targetStage === 'review') {
          updates.push('todo_at = COALESCE(todo_at, created_at, NOW())');
          updates.push('in_progress_at = COALESCE(in_progress_at, NOW())');
          updates.push('review_at = NOW()');
        } else if (targetStage === 'done') {
          updates.push('todo_at = COALESCE(todo_at, created_at, NOW())');
          updates.push('in_progress_at = COALESCE(in_progress_at, NOW())');
          updates.push('review_at = COALESCE(review_at, NOW())');
        }
      }
    }

    // Determine completion state:
    // 1) Explicit is_complete in body takes precedence.
    // 2) If moving into a done list and is_complete was not passed: marks card complete.
    // 3) If moving out of a done list into an active list and is_complete was not passed: marks card active.
    let effectiveIsComplete = is_complete;
    if (targetList) {
      if (isTargetDone) {
        effectiveIsComplete = true;
      } else if (Number(oldCard.list_id) !== Number(list_id)) {
        const oldListDone = Boolean(oldCard.is_done_list || ['done', 'completed', 'finished', 'closed', 'archive', 'archived'].includes(String(oldCard.list_name || '').trim().toLowerCase()));
        if (oldListDone || Boolean(oldCard.is_complete)) {
          effectiveIsComplete = false;
        }
      }
    }

    if (effectiveIsComplete !== undefined) {
      updates.push('is_complete = ?');
      values.push(effectiveIsComplete ? 1 : 0);
    }

    const isCompleting = Boolean(effectiveIsComplete);
    let validCompletedByIds = [];
    if (isCompleting) {
      // Multi-assignee completion credit check
      const assigneeRows = await req.db.query(
        'SELECT user_id FROM card_members WHERE card_id = ?',
        [cardId]
      );
      const assigneeIds = assigneeRows.map((r) => Number(r.user_id));
      const assigneeSet = new Set(assigneeIds);

      if (assigneeIds.length >= 2) {
        const requestedIds = Array.isArray(req.body.completed_by_user_ids)
          ? [...new Set(req.body.completed_by_user_ids.map(Number).filter((id) => assigneeSet.has(id)))]
          : null;

        if (requestedIds !== null) {
          if (requestedIds.length === 0) {
            return res.status(400).json({
              error: {
                message: 'Please select at least one assignee who completed this task',
                code: 'COMPLETED_BY_REQUIRED'
              }
            });
          }
          validCompletedByIds = requestedIds;
        } else if (!oldCard.is_complete) {
          return res.status(400).json({
            error: {
              message: 'Please select which assignee(s) completed this task',
              code: 'COMPLETED_BY_REQUIRED'
            }
          });
        }
      } else if (assigneeIds.length === 1) {
        validCompletedByIds = [assigneeIds[0]];
      }

      // Requirement 4: a card that was open more than 2 working days asks for a one-line result (min 20 characters, optional link) when moved to a done list. Cards open 2 days or less need nothing.
      try {
        const [boardRow] = await req.db.query(
          'SELECT b.workspace_id, w.settings FROM boards b JOIN workspaces w ON b.workspace_id = w.id WHERE b.id = ?',
          [oldCard.board_id]
        );
        let wsSettings = {};
        try {
          wsSettings = typeof boardRow?.settings === 'string' ? JSON.parse(boardRow.settings) : (boardRow?.settings || {});
        } catch {}
        const workingDays = wsSettings?.working_days || [1, 2, 3, 4, 5];
        const holidays = wsSettings?.holidays || [];
        const sourceStageForCompletion = classifyListStage({ name: oldCard.list_name, is_done_list: oldCard.is_done_list });
        let openWorkingDays = 0;
        if (sourceStageForCompletion === 'review') {
          // For cards coming from Review, only measure time spent in Review (do not blame tester/assigner for assignee's earlier time)
          openWorkingDays = oldCard.review_at
            ? calculateWorkingDaysOpen(oldCard.review_at, new Date(), workingDays, holidays)
            : 0;
        } else {
          const startDate = oldCard.first_moved_or_assigned_at || oldCard.created_at;
          openWorkingDays = calculateWorkingDaysOpen(startDate, new Date(), workingDays, holidays);
        }

        if (openWorkingDays > 2) {
          const outcomeNote = req.body.completion_note !== undefined ? req.body.completion_note : oldCard.completion_note;
          if (!outcomeNote || String(outcomeNote).trim().length < 20) {
            return res.status(400).json({
              error: {
                message: 'A one-line result of at least 20 characters is required when completing a task open for more than 2 working days',
                code: 'ONE_LINE_RESULT_REQUIRED'
              }
            });
          }
          if (req.body.completion_note !== undefined) {
            updates.push('completion_note = ?');
            values.push(sanitizePlain(outcomeNote));
          }
        }
      } catch (err) {
        // Fallback if settings query fails
      }

      if (!oldCard.completed_at) {
        updates.push('completed_at = NOW()');
        updates.push('completed_by = ?');
        values.push(validCompletedByIds[0] || req.user.id);
      } else if (validCompletedByIds.length > 0) {
        updates.push('completed_by = ?');
        values.push(validCompletedByIds[0]);
      }

      // Immediate Auto-Archive check: if workspace policy is 0 days, automatically archive completed task immediately
      try {
        const [wsRow] = await req.db.query(
          'SELECT settings FROM workspaces WHERE id = ?',
          [oldCard.workspace_id]
        );
        let wsSettings = {};
        try {
          wsSettings = typeof wsRow?.settings === 'string' ? JSON.parse(wsRow.settings) : (wsRow?.settings || {});
        } catch {}
        const archiveSetting = wsSettings?.workspace_defaults?.autoArchiveDays ??
                               wsSettings?.project_defaults?.autoArchiveDays;
        // Only immediately archive when the workspace policy is explicitly "0 days"
        // AND the card was truly completed by an explicit user action (not just
        // inferred from moving into a done-list without is_complete being set in
        // the request body). This prevents cards from being archived the moment
        // they are created in a list that happens to be flagged as done.
        const isExplicitCompletion = is_complete === true || is_complete === 1;
        if ((archiveSetting === '0' || archiveSetting === 0) && is_archived === undefined && isExplicitCompletion) {
          is_archived = true;
        }
      } catch (wsErr) {}
    } else if (effectiveIsComplete === false) {
      updates.push('completed_at = NULL');
      updates.push('completed_by = NULL');
      updates.push('completion_note = NULL');
      updates.push('completion_evidence_url = NULL');
      updates.push('completion_attachment_id = NULL');
    }

    if (req.body.completion_note !== undefined) {
      updates.push('completion_note = ?');
      values.push(req.body.completion_note ? sanitizePlain(req.body.completion_note) : null);
    }
    if (req.body.completion_evidence_url !== undefined) {
      updates.push('completion_evidence_url = ?');
      values.push(req.body.completion_evidence_url ? String(req.body.completion_evidence_url).trim() : null);
    }
    if (req.body.completion_attachment_id !== undefined) {
      updates.push('completion_attachment_id = ?');
      values.push(req.body.completion_attachment_id ? Number(req.body.completion_attachment_id) : null);
    }

    if (list_id !== undefined && list_id !== oldCard.list_id) {
      if (!oldCard.first_moved_or_assigned_at) {
        updates.push('first_moved_or_assigned_at = NOW()');
      }
    }

    if (is_archived !== undefined) {
      updates.push('is_archived = ?');
      values.push(is_archived ? 1 : 0);
    }

    if (updates.length === 0) {
      return res.status(400).json({ error: { message: 'No fields to update', code: 'BAD_REQUEST' } });
    }

    let updatedCard;
    values.push(cardId);

    await req.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE cards SET ${updates.join(', ')} WHERE id = ?`,
        values
      );

      if (isCompleting && validCompletedByIds.length > 0) {
        await tx.execute('DELETE FROM card_completed_by WHERE card_id = ?', [cardId]);
        for (const uid of validCompletedByIds) {
          await tx.execute(
            'INSERT IGNORE INTO card_completed_by (card_id, user_id, recorded_by_user_id) VALUES (?, ?, ?)',
            [cardId, uid, req.user.id]
          );
        }
      } else if (effectiveIsComplete === false) {
        await tx.execute('DELETE FROM card_completed_by WHERE card_id = ?', [cardId]);
      }

      const [resCard] = await tx.query('SELECT * FROM cards WHERE id = ?', [cardId]);
      updatedCard = resCard;

      if (list_id !== undefined && list_id !== oldCard.list_id) {
        const newListRes = await tx.query('SELECT name FROM lists WHERE id = ?', [list_id]);
        const newListName = newListRes[0]?.name || 'another list';
        await logActivity(oldCard.board_id, cardId, req.user.id, 'moved_card', {
          title: updatedCard.title,
          from: oldCard.list_name,
          to: newListName,
          from_list_name: oldCard.list_name,
          to_list_name: newListName
        }, tx);
        await notify(
          {
            eventType: 'card.moved',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: updatedCard.title, fromList: oldCard.list_name, toList: newListName, boardName: oldCard.board_name }
          },
          tx
        );

        // Targeted Review Workflow Notifications between Assigner and Assignee ONLY
        const fromStage = detectListStage(oldCard.list_name);
        const toStage = detectListStage(newListName);

        // 1. Assignee puts card in Review list -> Assigner gets notification
        if (toStage === 'review' && fromStage !== 'review') {
          await notify(
            {
              eventType: 'card.submitted_for_review',
              actorUserId: req.user.id,
              boardId: oldCard.board_id,
              cardId,
              tenantId: req.tenant?.id || null,
              meta: {
                cardTitle: updatedCard.title,
                fromList: oldCard.list_name,
                toList: newListName,
                boardName: oldCard.board_name
              }
            },
            tx
          );
        }

        // 2. Assigner puts card back in In Progress / To Do -> Assignee gets notification (with recent comment feedback if present)
        if (fromStage === 'review' && (toStage === 'in_progress' || toStage === 'todo')) {
          let feedbackText = '';
          try {
            const recentComments = await tx.query(
              `SELECT body FROM comments 
               WHERE card_id = ? AND user_id = ? 
               ORDER BY created_at DESC LIMIT 1`,
              [cardId, req.user.id]
            );
            if (recentComments.length > 0 && recentComments[0].body) {
              const cleanSnippet = recentComments[0].body.replace(/<[^>]*>/g, '').trim();
              if (cleanSnippet) {
                feedbackText = ` with note: "${cleanSnippet.substring(0, 80)}${cleanSnippet.length > 80 ? '...' : ''}"`;
              }
            }
          } catch (e) {}

          await notify(
            {
              eventType: 'card.changes_requested',
              actorUserId: req.user.id,
              boardId: oldCard.board_id,
              cardId,
              tenantId: req.tenant?.id || null,
              meta: {
                cardTitle: updatedCard.title,
                fromList: oldCard.list_name,
                toList: newListName,
                boardName: oldCard.board_name,
                feedbackText
              }
            },
            tx
          );
        }
      }

      if (title !== undefined && title !== oldCard.title) {
        await logActivity(oldCard.board_id, cardId, req.user.id, 'card_renamed', {
          card_title: title,
          old_title: oldCard.title,
          title
        }, tx);
        await notify(
          {
            eventType: 'card.renamed',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: title, oldTitle: oldCard.title }
          },
          tx
        );
      }

      if (description !== undefined && String(description || '') !== String(oldCard.description || '')) {
        const stripHtml = (v) => String(v || '').replace(/<[^>]*>/g, '').trim();
        const hadDesc = stripHtml(oldCard.description).length > 0;
        const hasDesc = stripHtml(description).length > 0;
        const changeType = !hadDesc && hasDesc ? 'added' : hadDesc && !hasDesc ? 'removed' : 'updated';
        await logActivity(oldCard.board_id, cardId, req.user.id, 'card_description_updated', {
          card_title: updatedCard.title,
          title: updatedCard.title,
          change_type: changeType
        }, tx);
        await notify(
          {
            eventType: 'card.description_changed',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: updatedCard.title }
          },
          tx
        );
      }

      const oldDueIso = oldCard.due_date ? new Date(oldCard.due_date).toISOString() : null;
      const formattedDue = formatSqlDateTime(due_date);
      const newDueIso = due_date ? (formattedDue ? new Date(due_date).toISOString() : null) : null;

      if (due_date !== undefined && oldDueIso !== newDueIso) {
        await logActivity(oldCard.board_id, cardId, req.user.id, 'due_date_changed', {
          title: updatedCard.title,
          due_date: formattedDue
        }, tx, req.tenant?.id || req.db?.tenantId);

        let dueEventType = 'card.due_date_changed';
        if (!oldDueIso && newDueIso) dueEventType = 'card.due_date_set';
        else if (oldDueIso && !newDueIso) dueEventType = 'card.due_date_removed';

        await notify(
          {
            eventType: dueEventType,
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || req.db?.tenantId || tx?.tenantId,
            meta: { cardTitle: updatedCard.title, dueDate: formattedDue }
          },
          tx
        );
      }

      const oldStartIso = oldCard.start_date ? new Date(oldCard.start_date).toISOString() : null;
      const formattedStart = formatSqlDateTime(start_date);
      const newStartIso = start_date ? (formattedStart ? new Date(start_date).toISOString() : null) : null;

      if (start_date !== undefined && oldStartIso !== newStartIso) {
        await logActivity(oldCard.board_id, cardId, req.user.id, 'start_date_changed', {
          title: updatedCard.title,
          start_date: formattedStart
        }, tx, req.tenant?.id || req.db?.tenantId);
      }

      if (is_complete !== undefined && Boolean(is_complete) !== Boolean(oldCard.is_complete)) {
        await logActivity(
          oldCard.board_id,
          cardId,
          req.user.id,
          is_complete ? 'marked_complete' : 'marked_incomplete',
          { title: updatedCard.title }
        , tx);
        await notify(
          {
            eventType: is_complete ? 'card.completed' : 'card.reopened',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: updatedCard.title }
          },
          tx
        );
      }

      if (req.body.cover_url !== undefined && req.body.cover_url !== oldCard.cover_url) {
        await logActivity(oldCard.board_id, cardId, req.user.id, 'card_cover_changed', {
          card_title: updatedCard.title
        }, tx);
        await notify(
          {
            eventType: 'card.cover_changed',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: updatedCard.title }
          },
          tx
        );
      }

      if (is_archived !== undefined && Boolean(is_archived) !== Boolean(oldCard.is_archived)) {
        await logActivity(oldCard.board_id, cardId, req.user.id, is_archived ? 'card_archived' : 'card_restored', {
          card_title: updatedCard.title
        }, tx);
        await notify(
          {
            eventType: is_archived ? 'card.archived' : 'card.restored',
            actorUserId: req.user.id,
            boardId: oldCard.board_id,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle: updatedCard.title }
          },
          tx
        );
      }
    });

    const fullCard = await getFullCard(cardId, req.db);

    if (list_id !== undefined || position !== undefined) {
      broadcastBoardEvent(
        oldCard.board_id,
        'card:moved',
        {
          cardId,
          fromListId: oldCard.list_id,
          toListId: updatedCard.list_id,
          targetListId: updatedCard.list_id,
          newPosition: updatedCard.position,
          position: updatedCard.position,
          card: fullCard || updatedCard
        },
        originId
      , req.tenant ? req.tenant.id : null);
    } else {
      broadcastBoardEvent(
        oldCard.board_id,
        'card:updated',
        { cardId, updates: req.body, card: fullCard || updatedCard },
        originId
      , req.tenant ? req.tenant.id : null);
    }

    if (is_archived === true) {
      broadcastBoardEvent(
        oldCard.board_id,
        'card:archived',
        { cardId, boardId: oldCard.board_id },
        originId,
        req.tenant ? req.tenant.id : null
      );
      broadcastWorkspaceEvent(
        oldCard.workspace_id,
        'card:archived',
        { cardId, boardId: oldCard.board_id },
        originId,
        req.tenant ? req.tenant.id : null
      );
    }

    await processOutbox(req.db, req.tenant?.id);

    let delayReasonPrompt = null;
    if (targetList && Number(oldCard.list_id) !== Number(list_id)) {
      const sourceStage = classifyListStage({ name: oldCard.list_name, is_done_list: oldCard.is_done_list });
      const targetStage = classifyListStage(targetList);

      const isRelevantTransition =
        !req.body.completion_note &&
        (
          ((sourceStage === 'todo' || sourceStage === 'in_progress') && targetStage === 'review') ||
          (sourceStage === 'review' && (targetStage === 'in_progress' || targetStage === 'done'))
        );

      if (isRelevantTransition) {
        try {
          const [wsRow] = await req.db.query('SELECT settings FROM workspaces WHERE id = ?', [oldCard.workspace_id]);
          const { timezone, workingDays, holidays } = getWorkspaceCalendarConfig(wsRow?.settings);
          const { dateStr: todayStr } = getWorkspaceNowParts(timezone, new Date());

          const [memberRows, assignerRows] = await Promise.all([
            req.db.query('SELECT 1 FROM card_members WHERE card_id = ? AND user_id = ?', [cardId, req.user.id]),
            req.db.query(
              `SELECT 1 FROM card_assigners WHERE card_id = ? AND user_id = ?
               UNION
               SELECT 1 FROM cards c WHERE c.id = ? AND c.created_by = ?
                 AND NOT EXISTS (SELECT 1 FROM card_assigners ca2 WHERE ca2.card_id = c.id)`,
              [cardId, req.user.id, cardId, req.user.id]
            )
          ]);

          let existingDelayReasons = [];
          try {
            existingDelayReasons = await req.db.query(
              'SELECT * FROM card_delay_reasons WHERE card_id = ?',
              [cardId]
            );
          } catch (tblErr) {
            if (!(tblErr && (tblErr.code === 'ER_NO_SUCH_TABLE' || /doesn't exist/i.test(tblErr.message || '')))) {
              throw tblErr;
            }
          }

          const prompt = evaluateTransitionDelay({
            oldCard,
            sourceStage,
            targetStage,
            isAssignee: Array.isArray(memberRows) && memberRows.length > 0,
            isAssigner: Array.isArray(assignerRows) && assignerRows.length > 0,
            todayStr,
            workingDays,
            holidays,
            existingDelayReasons
          });

          if (prompt && prompt.required) {
            delayReasonPrompt = {
              ...prompt,
              workspace_id: oldCard.workspace_id
            };
          }
        } catch (promptErr) {
          // Non-blocking: card move already succeeded
          console.error('[cards.js] Failed to evaluate transition delay prompt:', promptErr);
        }
      }
    }

    return res.json({
      card: fullCard || updatedCard,
      ...(delayReasonPrompt ? { delay_reason_prompt: delayReasonPrompt } : {})
    });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/cards/:id
router.delete(
  '/:id',
  requireAuth,
  requirePermission({
    ownership: async (req) => {
      const db = getActiveDb(req);
      const rows = await db.query('SELECT created_by FROM cards WHERE id = ?', [req.params.id]);
      return rows[0] && rows[0].created_by && Number(rows[0].created_by) === Number(req.user.id);
    },
    own: ['task.delete_own', 'task.delete'],
    any: 'task.delete'
  }),
  async (req, res, next) => {
  const cardId = Number(req.params.id);
  if (isNaN(cardId)) return next();
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT c.title, c.created_by, l.board_id, b.workspace_id FROM cards c JOIN lists l ON c.list_id = l.id JOIN boards b ON l.board_id = b.id WHERE c.id = ?',
      [cardId]
    );

    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }

    const { title: cardTitle, board_id: boardId, workspace_id: workspaceId } = cardRes[0];

    await notify(
      {
        eventType: 'card.deleted',
        actorUserId: req.user.id,
        boardId,
        cardId,
        tenantId: req.tenant?.id || null,
        meta: { cardTitle }
      },
      req.db
    );

    await req.db.execute('DELETE FROM cards WHERE id = ? AND list_id IN (SELECT id FROM lists WHERE board_id = ?)', [cardId, boardId]);

    await logActivity(boardId, null, req.user.id, 'card_deleted', {
      card_id: cardId,
      card_title: cardTitle,
      title: cardTitle
    }, req.db);

    try {
      await auditService.record({
        db: req.db,
        action: 'card.deleted',
        category: 'card',
        entityType: 'card',
        entityId: cardId,
        entityLabel: cardTitle,
        cardId,
        boardId,
        workspaceId,
        actorUserId: req.user.id,
        meta: {
          card_id: cardId,
          card_title: cardTitle,
          board_id: boardId,
          workspace_id: workspaceId,
          deleted_by_user_id: req.user.id,
          deleted_at: new Date().toISOString()
        }
      });
      res.locals._auditRecorded = true;
    } catch (auditErr) {
      console.warn('[WARN] Audit logging for card deletion failed:', auditErr.message);
    }

    broadcastBoardEvent(boardId, 'card:deleted', { cardId }, originId, req.tenant ? req.tenant.id : null);

    return res.json({ message: 'Card deleted successfully', id: cardId });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/labels (Toggle label assignment on card)
router.post('/:id/labels', requireAuth, requirePermission('task.edit'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { label_id } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT l.board_id FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?',
      [cardId]
    );
    const boardId = cardRes[0]?.board_id;

    const existing = await req.db.query(
      'SELECT * FROM card_labels WHERE card_id = ? AND label_id = ?',
      [cardId, label_id]
    );

    const labelRes = await req.db.query('SELECT name FROM labels WHERE id = ?', [label_id]);
    const labelName = labelRes[0]?.name || 'Label';

    let action = '';
    if (existing.length > 0) {
      await req.db.execute('DELETE FROM card_labels WHERE card_id = ? AND label_id = ?', [cardId, label_id]);
      action = 'removed';
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'label_removed', { label_name: labelName }, req.db);
        const cardTitleRes = await req.db.query('SELECT title FROM cards WHERE id = ?', [cardId]);
        await notify(
          {
            eventType: 'card.label_removed',
            actorUserId: req.user.id,
            boardId,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { labelName, cardTitle: cardTitleRes[0]?.title || 'Card' }
          },
          req.db
        );
      }
    } else {
      await req.db.execute('INSERT IGNORE INTO card_labels (card_id, label_id) VALUES (?, ?)', [cardId, label_id]);
      action = 'added';
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'label_added', { label_name: labelName }, req.db);
        const cardTitleRes = await req.db.query('SELECT title FROM cards WHERE id = ?', [cardId]);
        await notify(
          {
            eventType: 'card.label_added',
            actorUserId: req.user.id,
            boardId,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { labelName, cardTitle: cardTitleRes[0]?.title || 'Card' }
          },
          req.db
        );
      }
    }

    if (boardId) {
      const fullCard = await getFullCard(cardId, req.db);
      broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
    }

    return res.json({ action, label_id });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/members (Toggle member assignment on card)
router.post(
  '/:id/members',
  requireAuth,
  requirePermissionForBody((req) => {
    const isSelf = Number(req.body.user_id) === Number(req.user.id);
    if (isSelf) {
      return { any: ['task.assign_self', 'task.assign'] };
    }
    return 'task.assign';
  }),
  async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { user_id } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT c.title, c.created_by, l.board_id, b.workspace_id FROM cards c JOIN lists l ON c.list_id = l.id JOIN boards b ON l.board_id = b.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0]?.board_id;
    const workspaceId = cardRes[0]?.workspace_id;
    const cardTitle = cardRes[0]?.title || 'Card';

    // Section 5.2: The target must be a member of that board with task.view
    const canTargetView = await userHasPermission(user_id, workspaceId, 'task.view', req.db, boardId);
    if (!canTargetView) {
      return res.status(400).json({
        error: {
          message: 'Target user must be a member of this board with task.view permission',
          code: 'INVALID_ASSIGNEE'
        }
      });
    }

    const userRes = await req.db.query('SELECT name FROM users WHERE id = ?', [req.user.id]);
    const actorName = userRes[0]?.name || 'Someone';

    const targetUserRes = await req.db.query('SELECT name, email FROM users WHERE id = ?', [user_id]);
    const targetUser = targetUserRes[0];
    const targetUserName = targetUser?.name || 'Member';

    const existing = await req.db.query(
      'SELECT * FROM card_members WHERE card_id = ? AND user_id = ?',
      [cardId, user_id]
    );

    // Fetch card assigners and creator to verify assigner authority:
    // Only assigners of this card (or creator / manager / tenant owner) can add or remove assignees.
    const assignerRows = await req.db.query(
      'SELECT user_id FROM card_assigners WHERE card_id = ?',
      [cardId]
    );
    const isCallerAssigner = assignerRows.some((a) => Number(a.user_id) === Number(req.user.id));
    const isCreator = Number(cardRes[0]?.created_by) === Number(req.user.id);
    const isManagerOrOwner = await checkIsManagerOrOwner(req.db, req.user.id, workspaceId, boardId, req.tenant);
    const hasBulkEdit = await userHasPermission(req.user.id, workspaceId, 'task.bulk_edit', req.db, boardId, req);
    const isAuthorizedAssigner = isCallerAssigner || isCreator || hasBulkEdit || isManagerOrOwner;

    if (!isAuthorizedAssigner) {
      if (existing.length > 0) {
        if (Number(user_id) === Number(req.user.id)) {
          return res.status(403).json({
            error: {
              message: 'You cannot remove yourself as an assignee from this card. Only card assigners can manage assignees.',
              code: 'FORBIDDEN'
            }
          });
        }
        return res.status(403).json({
          error: {
            message: 'Only card assigners or administrators can remove assignees from this card.',
            code: 'FORBIDDEN'
          }
        });
      } else {
        return res.status(403).json({
          error: {
            message: 'Only card assigners or administrators can assign members to this card.',
            code: 'FORBIDDEN'
          }
        });
      }
    }

    let action = '';
    if (existing.length > 0) {
      await req.db.execute('DELETE FROM card_members WHERE card_id = ? AND user_id = ?', [cardId, user_id]);
      action = 'removed';
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'member_removed', { member_name: targetUserName }, req.db);
        await notify(
          {
            eventType: 'card.unassigned',
            actorUserId: req.user.id,
            targetUserId: user_id,
            boardId,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle }
          },
          req.db
        );
      }
    } else {
      // Adding a new assignee - team members can assign anyone on the board (and self-assign)
      // No assigner block: anyone on the board can be assigned as an assignee

      await req.db.execute(
        'INSERT INTO card_members (card_id, user_id, assigned_by_user_id) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE assigned_by_user_id = COALESCE(assigned_by_user_id, VALUES(assigned_by_user_id))',
        [cardId, user_id, req.user.id]
      );
      await req.db.execute(
        'UPDATE cards SET first_moved_or_assigned_at = COALESCE(first_moved_or_assigned_at, NOW()) WHERE id = ?',
        [cardId]
      );
      action = 'added';
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'member_added', { member_name: targetUserName }, req.db);
        await notify(
          {
            eventType: 'card.assigned',
            actorUserId: req.user.id,
            targetUserId: user_id,
            boardId,
            cardId,
            tenantId: req.tenant?.id || null,
            meta: { cardTitle }
          },
          req.db
        );
      }
    }

    if (boardId) {
      const fullCard = await getFullCard(cardId, req.db);
      broadcastBoardEvent(
        boardId,
        action === 'added' ? 'member:added' : 'member:removed',
        { cardId, userId: user_id, member: targetUser, action },
        originId,
        req.tenant ? req.tenant.id : null
      );
      broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
    }

    sendUserEvent(user_id, 'user:workspace_tasks_updated', { cardId, action }, req.tenant ? req.tenant.id : null);

    return res.json({ action, user_id });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/assigners (Toggle assigner on card)
router.post('/:id/assigners', requireAuth, requirePermission('task.edit'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { user_id } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT c.title, c.created_by, l.board_id, b.workspace_id FROM cards c JOIN lists l ON c.list_id = l.id JOIN boards b ON l.board_id = b.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0]?.board_id;
    const workspaceId = cardRes[0]?.workspace_id;
    const cardTitle = cardRes[0]?.title || 'Card';

    const targetUserRes = await req.db.query(
      `SELECT u.id, u.name, u.email
       FROM users u
       JOIN workspace_members wm ON wm.user_id = u.id AND wm.workspace_id = ?
       WHERE u.id = ?`,
      [workspaceId, user_id]
    );
    if (targetUserRes.length === 0) {
      return res.status(404).json({ error: { message: 'User is not a member of this workspace', code: 'NOT_FOUND' } });
    }
    const targetUser = targetUserRes[0];
    const targetUserName = targetUser?.name || 'User';

    const beforeAssigners = (await req.db.query(
      'SELECT u.id, u.name FROM card_assigners ca JOIN users u ON ca.user_id = u.id WHERE ca.card_id = ?',
      [cardId]
    )).map((u) => ({ id: u.id, name: u.name }));

    // Authorization check: Only existing assigners of this card, creator, or managers/owners can modify card assigners
    const isCallerAssigner = beforeAssigners.some((a) => Number(a.id) === Number(req.user.id));
    const isCreator = Number(cardRes[0]?.created_by) === Number(req.user.id);
    const isManagerOrOwner = await checkIsManagerOrOwner(req.db, req.user.id, workspaceId, boardId, req.tenant);
    const hasBulkEdit = await userHasPermission(req.user.id, workspaceId, 'task.bulk_edit', req.db, boardId, req);
    const isAuthorized = isCallerAssigner || isCreator || hasBulkEdit || isManagerOrOwner;

    if (!isAuthorized) {
      return res.status(403).json({
        error: {
          message: 'Only card assigners or administrators can modify card assigners.',
          code: 'FORBIDDEN'
        }
      });
    }

    const existing = await req.db.query(
      'SELECT * FROM card_assigners WHERE card_id = ? AND user_id = ?',
      [cardId, user_id]
    );

    let action = '';
    if (existing.length > 0) {
      await req.db.execute('DELETE FROM card_assigners WHERE card_id = ? AND user_id = ?', [cardId, user_id]);
      action = 'removed';
    } else {
      await req.db.execute('INSERT IGNORE INTO card_assigners (card_id, user_id) VALUES (?, ?)', [cardId, user_id]);
      action = 'added';
    }

    const afterAssigners = (await req.db.query(
      'SELECT u.id, u.name FROM card_assigners ca JOIN users u ON ca.user_id = u.id WHERE ca.card_id = ?',
      [cardId]
    )).map((u) => ({ id: u.id, name: u.name }));

    const auditAction = action === 'removed' ? 'card.assigner_removed' : 'card.assigner_added';
    const activityAction = action === 'removed' ? 'assigner_removed' : 'assigner_added';

    if (boardId) {
      await auditService.record({
        action: auditAction,
        category: 'card',
        entityType: 'card',
        entityId: cardId,
        entityLabel: cardTitle,
        boardId,
        cardId,
        actorUserId: req.user.id,
        targetUserId: user_id,
        targetUserName,
        outcome: 'success',
        severity: 'info',
        changes: [{ field: 'assigners', from: beforeAssigners, to: afterAssigners }],
        meta: {
          assigner_name: targetUserName,
          before: beforeAssigners,
          after: afterAssigners
        },
        activityAction,
        activityMeta: {
          assigner_name: targetUserName,
          before: beforeAssigners,
          after: afterAssigners
        },
        db: req.db
      });
    }

    if (boardId) {
      const fullCard = await getFullCard(cardId, req.db);
      broadcastBoardEvent(
        boardId,
        'card:updated',
        { cardId, card: fullCard },
        originId,
        req.tenant ? req.tenant.id : null
      );
    }

    return res.json({ action, user_id });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/copy (Deep copy card)
router.post('/:id/copy', requireAuth, requirePermission('task.duplicate'), async (req, res, next) => {
  const sourceCardId = Number(req.params.id);
  const { list_id, title } = req.body;
  const originId = req.headers['x-origin-id'];

  if (!list_id) {
    return res.status(400).json({ error: { message: 'Target list_id is required', code: 'BAD_REQUEST' } });
  }

  try {
    // 1. Fetch source card with full details
    const sourceCard = await getFullCard(sourceCardId, req.db);
    if (!sourceCard) {
      return res.status(404).json({ error: { message: 'Source card not found', code: 'NOT_FOUND' } });
    }

    const srcListRes = await req.db.query(
      `SELECT l.id, l.name, l.board_id, b.workspace_id, b.name as board_name 
       FROM lists l 
       JOIN boards b ON l.board_id = b.id 
       WHERE l.id = ?`,
      [sourceCard.list_id]
    );
    const srcList = srcListRes[0] || {};

    // 2. Fetch target list & board
    const listRes = await req.db.query(
      `SELECT l.id, l.name, l.board_id, b.workspace_id, b.name as board_name 
       FROM lists l 
       JOIN boards b ON l.board_id = b.id 
       WHERE l.id = ? AND l.is_archived = 0`,
      [list_id]
    );
    if (listRes.length === 0) {
      return res.status(404).json({ error: { message: 'Target list not found', code: 'NOT_FOUND' } });
    }
    const targetList = listRes[0];
    const targetBoardId = targetList.board_id;
    const targetWorkspaceId = targetList.workspace_id;

    // Check permission on target workspace / board
    const hasCreatePerm = await userHasPermission(req.user.id, targetWorkspaceId, 'task.create', req.db, targetBoardId);
    if (!hasCreatePerm) {
      return res.status(403).json({ error: { message: 'No permission to create cards in target board', code: 'FORBIDDEN' } });
    }

    // 3. Calculate position in target list
    const maxPosRes = await req.db.query(
      'SELECT MAX(position) as max_pos FROM cards WHERE list_id = ?',
      [list_id]
    );
    const maxPos = maxPosRes[0]?.max_pos;
    const position = maxPos ? Number(maxPos) + 1000.0 : 1000.0;

    const newTitle = title?.trim() ? sanitizePlain(title.trim()) : `(Copy) ${sourceCard.title}`;

    // 4. Insert new card
    const cardExec = await req.db.execute(
      `INSERT INTO cards (list_id, title, description, position, start_date, due_date, is_complete, created_by) 
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        list_id,
        newTitle,
        sourceCard.description || '',
        position,
        sourceCard.start_date ? formatSqlDateTime(sourceCard.start_date) : null,
        sourceCard.due_date ? formatSqlDateTime(sourceCard.due_date) : null,
        sourceCard.is_complete ? 1 : 0,
        req.user.id
      ]
    );
    const newCardId = cardExec.insertId;

    // 5. Add creator as default assigner
    await req.db.execute(
      'INSERT IGNORE INTO card_assigners (card_id, user_id) VALUES (?, ?)',
      [newCardId, req.user.id]
    );

    // Record default assigner audit & activity entry
    await auditService.record({
      action: 'card.assigner_added',
      category: 'card',
      entityType: 'card',
      entityId: newCardId,
      entityLabel: newTitle,
      workspaceId: targetWorkspaceId,
      boardId: targetBoardId,
      cardId: newCardId,
      actorUserId: req.user.id,
      targetUserId: req.user.id,
      targetUserName: req.user.name,
      outcome: 'success',
      severity: 'info',
      changes: [{ field: 'assigners', from: [], to: [{ id: req.user.id, name: req.user.name }] }],
      meta: { assigner_name: req.user.name, is_default: true, reason: 'creator_default_assigner' },
      activityAction: 'assigner_added',
      activityMeta: { assigner_name: req.user.name, before: [], after: [{ id: req.user.id, name: req.user.name }] },
      db: req.db
    });

    // 6. Copy Checklists & Items
    if (Array.isArray(sourceCard.checklists) && sourceCard.checklists.length > 0) {
      for (const chk of sourceCard.checklists) {
        const chkExec = await req.db.execute(
          'INSERT INTO checklists (card_id, title, position) VALUES (?, ?, ?)',
          [newCardId, chk.title, chk.position || 1000.0]
        );
        const newChkId = chkExec.insertId;
        if (Array.isArray(chk.items) && chk.items.length > 0) {
          for (const it of chk.items) {
            await req.db.execute(
              'INSERT INTO checklist_items (checklist_id, text, is_checked, position) VALUES (?, ?, ?, ?)',
              [newChkId, it.text, it.is_checked ? 1 : 0, it.position || 1000.0]
            );
          }
        }
      }
    }

    // 7. Copy Attachments / Images
    if (Array.isArray(sourceCard.attachments) && sourceCard.attachments.length > 0) {
      for (const att of sourceCard.attachments) {
        await req.db.execute(
          `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [
            newCardId,
            req.user.id,
            att.file_name,
            att.file_url,
            att.file_type || 'application/octet-stream',
            att.file_size_bytes || 0
          ]
        );
      }
    }

    // 8. Copy Labels: resolve on target board or create if missing
    if (Array.isArray(sourceCard.labels) && sourceCard.labels.length > 0) {
      for (const srcLabel of sourceCard.labels) {
        const existingLabelRes = await req.db.query(
          'SELECT id FROM labels WHERE board_id = ? AND LOWER(name) = LOWER(?) LIMIT 1',
          [targetBoardId, srcLabel.name]
        );

        let targetLabelId;
        if (existingLabelRes.length > 0) {
          targetLabelId = existingLabelRes[0].id;
        } else {
          const isCustom = srcLabel.is_custom !== undefined ? (srcLabel.is_custom ? 1 : 0) : 1;
          const createdBy = srcLabel.created_by_user_id || req.user.id;
          const newLabelExec = await req.db.execute(
            'INSERT INTO labels (board_id, name, color, created_by_user_id, is_custom) VALUES (?, ?, ?, ?, ?)',
            [targetBoardId, srcLabel.name, srcLabel.color || '#3b82f6', createdBy, isCustom]
          );
          targetLabelId = newLabelExec.insertId;
        }

        await req.db.execute(
          'INSERT IGNORE INTO card_labels (card_id, label_id) VALUES (?, ?)',
          [newCardId, targetLabelId]
        );
      }
    }

    // 9. Members & comments explicitly NOT copied

    // 10. Record card.copied audit event & dual-write created_card activity
    await auditService.record({
      action: 'card.copied',
      category: 'card',
      entityType: 'card',
      entityId: newCardId,
      entityLabel: newTitle,
      workspaceId: targetWorkspaceId,
      boardId: targetBoardId,
      cardId: newCardId,
      actorUserId: req.user.id,
      outcome: 'success',
      severity: 'info',
      changes: [
        { field: 'title', from: sourceCard.title, to: newTitle },
        { field: 'board_id', from: srcList.board_id, to: targetBoardId },
        { field: 'board_name', from: srcList.board_name, to: targetList.board_name },
        { field: 'list_id', from: sourceCard.list_id, to: list_id },
        { field: 'list_name', from: srcList.name, to: targetList.name }
      ],
      meta: {
        source_card_id: sourceCardId,
        source_card_title: sourceCard.title,
        source_board_id: srcList.board_id,
        source_board_name: srcList.board_name,
        source_list_id: sourceCard.list_id,
        source_list_name: srcList.name,
        target_board_id: targetBoardId,
        target_board_name: targetList.board_name,
        target_list_id: list_id,
        target_list_name: targetList.name
      },
      activityAction: 'created_card',
      activityMeta: { title: newTitle, copied_from: sourceCard.title },
      db: req.db
    });

    // 11. Notifications
    await notify(
      {
        eventType: 'card.copied',
        actorUserId: req.user.id,
        boardId: targetBoardId,
        cardId: newCardId,
        workspaceId: targetWorkspaceId,
        tenantId: req.tenant?.id || null,
        meta: { cardTitle: newTitle, boardName: targetList.board_name || 'Board' }
      },
      req.db
    );

    // 12. Fetch full new card
    const fullNewCard = await getFullCard(newCardId, req.db);

    // 13. Broadcast socket event to target board
    broadcastBoardEvent(targetBoardId, 'card:created', { card: fullNewCard }, originId, req.tenant ? req.tenant.id : null);

    return res.status(201).json({ card: fullNewCard });
  } catch (err) {
    next(err);
  }
});

// GET /api/cards/:id/attachments
router.get('/:id/attachments', requireAuth, requirePermission('attachment.view'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  try {
    const cardRes = await req.db.query(
      'SELECT l.board_id, b.workspace_id FROM cards c JOIN lists l ON c.list_id = l.id JOIN boards b ON l.board_id = b.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const { board_id: boardId, workspace_id: workspaceId } = cardRes[0];
    const hasPerm = await userHasPermission(req.user.id, workspaceId, 'attachment.view', req.db, boardId);
    if (!hasPerm) {
      return res.status(403).json({ error: { message: 'Access denied', code: 'FORBIDDEN' } });
    }
    const attachments = await req.db.query(
      `SELECT a.*, u.name as uploader_name FROM attachments a
       LEFT JOIN users u ON a.uploaded_by_user_id = u.id
       WHERE a.card_id = ? ORDER BY a.created_at DESC`,
      [cardId]
    );
    return res.json({ attachments });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/attachments (Handles BOTH file upload & link attachment)
router.post('/:id/attachments', requireAuth, requirePermission('attachment.upload'), (req, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      if (err.name === 'MulterError') {
        const msg = err.code === 'LIMIT_FILE_SIZE' ? 'File too large (maximum size is 20MB)' : `Upload error: ${err.message}`;
        return res.status(400).json({ error: { message: msg, code: err.code || 'BAD_REQUEST' } });
      }
      return next(err);
    }
    next();
  });
}, async (req, res, next) => {
  const cardId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT l.board_id, c.title FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0].board_id;

    let attachment;
    if (req.file) {
      // File upload
      const checksum = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
      const [dup] = await req.db.query('SELECT id FROM attachments WHERE card_id = ? AND checksum = ?', [cardId, checksum]);
      if (dup) {
        return res.status(409).json({
          error: { message: 'Duplicate attachment: this file or link already exists on this card', code: 'DUPLICATE_ATTACHMENT' }
        });
      }

      const saved = await localStorage.save(req.file, cardId, req.tenant ? req.tenant.id : 1);
      const attExec = await req.db.execute(
        `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes, checksum)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [cardId, req.user.id, saved.file_name, saved.file_url, saved.file_type, saved.file_size_bytes, checksum]
      );
      const [row] = await req.db.query('SELECT * FROM attachments WHERE id = ?', [attExec.insertId]);
      attachment = row;
    } else {
      // Link attachment
      const { link_url, display_name, url } = req.body || {};
      const targetUrl = (link_url || url || '').trim();
      if (!targetUrl) {
        return res.status(400).json({ error: { message: 'No file or link URL provided', code: 'BAD_REQUEST' } });
      }
      const checksum = crypto.createHash('sha256').update(targetUrl).digest('hex');
      const [dup] = await req.db.query('SELECT id FROM attachments WHERE card_id = ? AND checksum = ?', [cardId, checksum]);
      if (dup) {
        return res.status(409).json({
          error: { message: 'Duplicate attachment: this file or link already exists on this card', code: 'DUPLICATE_ATTACHMENT' }
        });
      }

      const fileName = display_name?.trim() || targetUrl;
      const attExec = await req.db.execute(
        `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes, checksum)
         VALUES (?, ?, ?, ?, 'link', 0, ?)`,
        [cardId, req.user.id, fileName, targetUrl, checksum]
      );
      const [row] = await req.db.query('SELECT * FROM attachments WHERE id = ?', [attExec.insertId]);
      attachment = row;
    }

    await logActivity(boardId, cardId, req.user.id, 'attachment_added', { file_name: attachment.file_name }, req.db);
    await notify(
      {
        eventType: 'attachment.added',
        actorUserId: req.user.id,
        boardId,
        cardId,
        tenantId: req.tenant?.id || null,
        meta: { fileName: attachment.file_name, cardTitle: cardRes[0].title }
      },
      req.db
    );

    const fullCard = await getFullCard(cardId, req.db);
    broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);

    return res.status(201).json({ attachment: { ...attachment, uploader_name: req.user.name } });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/attachments/file (Multipart file upload alias)
router.post('/:id/attachments/file', requireAuth, requirePermission('attachment.upload'), (req, res, next) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      if (err.name === 'MulterError') {
        const msg = err.code === 'LIMIT_FILE_SIZE' ? 'File too large (maximum size is 20MB)' : `Upload error: ${err.message}`;
        return res.status(400).json({ error: { message: msg, code: err.code || 'BAD_REQUEST' } });
      }
      return next(err);
    }
    next();
  });
}, async (req, res, next) => {
  const cardId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query(
      'SELECT l.board_id, c.title FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0].board_id;

    if (!req.file) {
      return res.status(400).json({ error: { message: 'No file uploaded', code: 'BAD_REQUEST' } });
    }

    const checksum = crypto.createHash('sha256').update(req.file.buffer).digest('hex');
    const [dup] = await req.db.query('SELECT id FROM attachments WHERE card_id = ? AND checksum = ?', [cardId, checksum]);
    if (dup) {
      return res.status(409).json({
        error: { message: 'Duplicate attachment: this file or link already exists on this card', code: 'DUPLICATE_ATTACHMENT' }
      });
    }

    const saved = await localStorage.save(req.file, cardId, req.tenant ? req.tenant.id : 1);
    const attExec = await req.db.execute(
      `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes, checksum)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [cardId, req.user.id, saved.file_name, saved.file_url, saved.file_type, saved.file_size_bytes, checksum]
    );
    const [attachment] = await req.db.query('SELECT * FROM attachments WHERE id = ?', [attExec.insertId]);

    await logActivity(boardId, cardId, req.user.id, 'attachment_added', { file_name: attachment.file_name }, req.db);
    await notify(
      {
        eventType: 'attachment.added',
        actorUserId: req.user.id,
        boardId,
        cardId,
        tenantId: req.tenant?.id || null,
        meta: { fileName: attachment.file_name, cardTitle: cardRes[0].title }
      },
      req.db
    );

    const fullCard = await getFullCard(cardId, req.db);
    broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);

    return res.status(201).json({ attachment: { ...attachment, uploader_name: req.user.name } });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/attachments/link (JSON link attachment alias)
router.post('/:id/attachments/link', requireAuth, requirePermission('attachment.upload'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { link_url, display_name } = req.body || {};
  const originId = req.headers['x-origin-id'];

  if (!link_url || !link_url.trim()) {
    return res.status(400).json({ error: { message: 'link_url is required', code: 'BAD_REQUEST' } });
  }

  try {
    const cardRes = await req.db.query(
      'SELECT l.board_id, c.title FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0].board_id;

    const fileName = display_name?.trim() || link_url.trim();
    const checksum = crypto.createHash('sha256').update(link_url.trim()).digest('hex');
    const [dup] = await req.db.query('SELECT id FROM attachments WHERE card_id = ? AND checksum = ?', [cardId, checksum]);
    if (dup) {
      return res.status(409).json({
        error: { message: 'Duplicate attachment: this file or link already exists on this card', code: 'DUPLICATE_ATTACHMENT' }
      });
    }

    const attExec = await req.db.execute(
      `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes, checksum)
       VALUES (?, ?, ?, ?, 'link', 0, ?)`,
      [cardId, req.user.id, fileName, link_url.trim(), checksum]
    );
    const [attachment] = await req.db.query('SELECT * FROM attachments WHERE id = ?', [attExec.insertId]);

    await logActivity(boardId, cardId, req.user.id, 'attachment_added', { file_name: attachment.file_name }, req.db);
    await notify(
      {
        eventType: 'attachment.added',
        actorUserId: req.user.id,
        boardId,
        cardId,
        tenantId: req.tenant ? req.tenant.id : null,
        meta: { fileName: attachment.file_name, cardTitle: cardRes[0].title }
      },
      req.db
    );

    const fullCard = await getFullCard(cardId, req.db);
    broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);

    return res.status(201).json({ attachment: { ...attachment, uploader_name: req.user.name } });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/cards/attachments/:id
router.delete(
  '/attachments/:id',
  requireAuth,
  requirePermission({
    ownership: async (req) => {
      const db = getActiveDb(req);
      const rows = await db.query('SELECT uploaded_by_user_id FROM attachments WHERE id = ?', [req.params.id]);
      return rows[0] && rows[0].uploaded_by_user_id && Number(rows[0].uploaded_by_user_id) === Number(req.user.id);
    },
    own: ['attachment.delete_own', 'attachment.delete_any', 'file.delete'],
    any: ['attachment.delete_any', 'file.delete']
  }),
  async (req, res, next) => {
  const attachmentId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    const attRes = await req.db.query(
      `SELECT a.*, l.board_id, b.workspace_id 
       FROM attachments a 
       JOIN cards c ON a.card_id = c.id 
       JOIN lists l ON c.list_id = l.id 
       JOIN boards b ON l.board_id = b.id 
       WHERE a.id = ?`,
      [attachmentId]
    );
    if (attRes.length === 0) {
      return res.status(404).json({ error: { message: 'Attachment not found', code: 'NOT_FOUND' } });
    }
    const att = attRes[0];
    const boardId = att.board_id;
    const workspaceId = att.workspace_id;

    if (att.file_type !== 'link') {
      if (att.file_url.startsWith('/uploads/')) {
        const relativeKey = att.file_url.replace('/uploads/', '');
        await localStorage.delete(relativeKey);
      } else if (att.file_url.startsWith('/api/files/')) {
        const relativeKey = att.file_url.replace('/api/files/', '');
        await localStorage.delete(relativeKey);
      }
    }

    await req.db.execute('DELETE FROM attachments WHERE id = ? AND card_id = ?', [attachmentId, att.card_id]);

    await logActivity(boardId, att.card_id, req.user.id, 'attachment_removed', {
      file_name: att.file_name,
      attachment_id: attachmentId
    }, req.db);

    try {
      await auditService.record({
        db: req.db,
        action: 'attachment.deleted',
        category: 'attachment',
        entityType: 'attachment',
        entityId: attachmentId,
        entityLabel: att.file_name || 'Attachment',
        cardId: att.card_id,
        boardId,
        workspaceId,
        actorUserId: req.user.id,
        meta: {
          attachment_id: attachmentId,
          file_name: att.file_name,
          card_id: att.card_id,
          board_id: boardId,
          workspace_id: workspaceId,
          deleted_by_user_id: req.user.id,
          deleted_at: new Date().toISOString()
        }
      });
      res.locals._auditRecorded = true;
    } catch (auditErr) {
      console.warn('[WARN] Audit logging for attachment deletion failed:', auditErr.message);
    }

    if (boardId) {
      const fullCard = await getFullCard(att.card_id, req.db);
      broadcastBoardEvent(boardId, 'card:updated', { cardId: att.card_id, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
      await notify({
        db: req.db,
        tenantId: req.tenant?.id,
        boardId,
        cardId: att.card_id,
        eventType: 'attachment.removed',
        actorId: req.user.id,
        data: { attachmentName: att.file_name || 'File', cardTitle: fullCard?.title || 'Card' }
      });
    }

    return res.json({ message: 'Attachment deleted successfully', id: attachmentId });
  } catch (err) {
    next(err);
  }
});

// GET /api/cards/:id/comments
router.get('/:id/comments', requireAuth, requirePermission('comment.view'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  try {
    const data = await commentService.getThreadedComments(req.db, cardId);
    return res.json(data);
  } catch (err) {
    next(err);
  }
});

// GET /api/cards/:id/mention-candidates
router.get('/:id/mention-candidates', requireAuth, requirePermission('comment.view'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const query = req.query.q || '';
  const limit = req.query.limit || 10;
  try {
    const cardRows = await req.db.query(
      'SELECT l.board_id FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?',
      [cardId]
    );
    if (cardRows.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const candidates = await commentService.searchMentionCandidates(req.db, {
      boardId: cardRows[0].board_id,
      query,
      limit
    });
    return res.json({ candidates });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/comments
router.post('/:id/comments', requireAuth, requirePermission('comment.create'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { body, parent_comment_id, mentions } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const comment = await commentService.createComment(req.db, {
      cardId,
      userId: req.user.id,
      body,
      parentCommentId: parent_comment_id ? Number(parent_comment_id) : null,
      clientMentionIds: mentions || [],
      originId,
      tenantId: req.tenant?.id || null
    });
    return res.status(201).json({ comment });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/cards/comments/:id
router.patch(
  '/comments/:id',
  requireAuth,
  requirePermission({
    ownership: async (req) => {
      const db = getActiveDb(req);
      const rows = await db.query('SELECT user_id FROM comments WHERE id = ?', [req.params.id]);
      return rows[0] && rows[0].user_id && Number(rows[0].user_id) === Number(req.user.id);
    },
    own: 'comment.edit_own',
    any: 'comment.edit_any'
  }),
  async (req, res, next) => {
  const commentId = Number(req.params.id);
  const { body } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const updated = await commentService.editComment(req.db, {
      commentId,
      userId: req.user.id,
      body,
      originId,
      tenantId: req.tenant?.id || null
    });
    return res.json({ comment: updated });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/cards/comments/:id
router.delete(
  '/comments/:id',
  requireAuth,
  requirePermission({
    ownership: async (req) => {
      const db = getActiveDb(req);
      const rows = await db.query('SELECT user_id FROM comments WHERE id = ?', [req.params.id]);
      return rows[0] && rows[0].user_id && Number(rows[0].user_id) === Number(req.user.id);
    },
    own: ['comment.delete_own', 'comment.delete_any'],
    any: 'comment.delete_any'
  }),
  async (req, res, next) => {
  const commentId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    await commentService.deleteComment(req.db, {
      commentId,
      userId: req.user.id,
      originId,
      tenantId: req.tenant?.id || null
    });
    res.locals._auditRecorded = true;
    return res.json({ message: 'Comment deleted' });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/checklists
router.post('/:id/checklists', requireAuth, requirePermission('checklist.create'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { title = 'Checklist', items = [] } = req.body;
  const originId = req.headers['x-origin-id'];

  try {
    const cardRes = await req.db.query('SELECT l.board_id FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?', [cardId]);
    if (cardRes.length === 0) {
      return res.status(404).json({ error: { message: 'Card not found', code: 'NOT_FOUND' } });
    }
    const boardId = cardRes[0]?.board_id;

    const filteredItems = (Array.isArray(items) ? items : [])
      .map((it) => (typeof it === 'string' ? it.trim() : it?.text?.trim()))
      .filter(Boolean);

    const chExec = await req.db.execute(
      'INSERT INTO checklists (card_id, title) VALUES (?, ?)',
      [cardId, sanitizePlain(title) || 'Checklist']
    );
    const checklistId = chExec.insertId;

    const insertedItems = [];
    for (let i = 0; i < filteredItems.length; i++) {
      const pos = (i + 1) * 1000.0;
      const itExec = await req.db.execute(
        'INSERT INTO checklist_items (checklist_id, text, position) VALUES (?, ?, ?)',
        [checklistId, sanitizePlain(filteredItems[i]), pos]
      );
      const [itRow] = await req.db.query('SELECT * FROM checklist_items WHERE id = ?', [itExec.insertId]);
      if (itRow) insertedItems.push({ ...itRow, is_checked: Boolean(itRow.is_checked) });
    }

    const [checklist] = await req.db.query('SELECT * FROM checklists WHERE id = ?', [checklistId]);

    if (boardId) {
      await logActivity(boardId, cardId, req.user.id, 'checklist_added', {
        checklist_title: checklist?.title || 'Checklist'
      }, req.db);
      const fullCard = await getFullCard(cardId, req.db);
      broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
      await notify({
        db: req.db,
        tenantId: req.tenant?.id,
        boardId,
        cardId,
        eventType: 'checklist.created',
        actorUserId: req.user.id,
        meta: { checklistTitle: checklist?.title || 'Checklist', cardTitle: fullCard?.title || 'Card' }
      });
    }

    return res.status(201).json({ checklist: { ...checklist, items: insertedItems } });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/checklists/:id
router.delete('/checklists/:id', requireAuth, requirePermission('checklist.delete'), async (req, res, next) => {
  const checklistId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    const chRes = await req.db.query('SELECT card_id, title FROM checklists WHERE id = ?', [checklistId]);
    if (chRes.length === 0) {
      return res.status(404).json({ error: { message: 'Checklist not found', code: 'NOT_FOUND' } });
    }
    const cardId = chRes[0]?.card_id;

    await req.db.execute('DELETE FROM checklists WHERE id = ? AND card_id = ?', [checklistId, cardId]);

    if (cardId) {
      const cardRes = await req.db.query('SELECT l.board_id FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?', [cardId]);
      const boardId = cardRes[0]?.board_id;
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'checklist_removed', {
          checklist_title: chRes[0]?.title || 'Checklist'
        }, req.db);

        try {
          await auditService.record({
            db: req.db,
            action: 'checklist.deleted',
            category: 'checklist',
            entityType: 'checklist',
            entityId: checklistId,
            entityLabel: chRes[0]?.title || 'Checklist',
            cardId,
            boardId,
            actorUserId: req.user.id,
            meta: {
              checklist_id: checklistId,
              checklist_title: chRes[0]?.title || 'Checklist',
              card_id: cardId,
              board_id: boardId,
              deleted_by_user_id: req.user.id,
              deleted_at: new Date().toISOString()
            }
          });
          res.locals._auditRecorded = true;
        } catch (auditErr) {
          console.warn('[WARN] Audit logging for checklist deletion failed:', auditErr.message);
        }

        const fullCard = await getFullCard(cardId, req.db);
        broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
        await notify({
          db: req.db,
          tenantId: req.tenant?.id,
          boardId,
          cardId,
          eventType: 'checklist.deleted',
          actorUserId: req.user.id,
          meta: { checklistTitle: chRes[0]?.title || 'Checklist', cardTitle: fullCard?.title || 'Card' }
        });
      }
    }

    return res.json({ message: 'Checklist deleted' });
  } catch (err) {
    next(err);
  }
});

// POST /api/checklist-items
router.post('/checklist-items', requireAuth, requirePermission('checklist.edit'), async (req, res, next) => {
  const { checklist_id, text } = req.body;
  const originId = req.headers['x-origin-id'];

  if (!text || !text.trim()) {
    return res.status(400).json({ error: { message: 'Item text cannot be empty', code: 'BAD_REQUEST' } });
  }

  try {
    const itemExec = await req.db.execute(
      'INSERT INTO checklist_items (checklist_id, text, created_by) VALUES (?, ?, ?)',
      [checklist_id, sanitizePlain(text), req.user.id]
    );
    const [item] = await req.db.query('SELECT * FROM checklist_items WHERE id = ?', [itemExec.insertId]);

    const chRes = await req.db.query('SELECT card_id, title FROM checklists WHERE id = ?', [checklist_id]);
    const cardId = chRes[0]?.card_id;
    if (cardId) {
      const cardRes = await req.db.query('SELECT l.board_id FROM cards c JOIN lists l ON c.list_id = l.id WHERE c.id = ?', [cardId]);
      const boardId = cardRes[0]?.board_id;
      if (boardId) {
        await logActivity(boardId, cardId, req.user.id, 'checklist_item_added', {
          item_text: text,
          checklist_title: chRes[0]?.title || 'Checklist'
        }, req.db);
        const fullCard = await getFullCard(cardId, req.db);
        broadcastBoardEvent(boardId, 'card:updated', { cardId, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
        await notify({
          db: req.db,
          tenantId: req.tenant?.id,
          boardId,
          cardId,
          eventType: 'checklist_item.added',
          actorUserId: req.user.id,
          meta: { itemText: text, checklistTitle: chRes[0]?.title || 'Checklist', cardTitle: fullCard?.title || 'Card' }
        });
      }
    }

    return res.status(201).json({ item });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/checklist-items/:id
router.patch('/checklist-items/:id', requireAuth, requirePermission('checklist.edit'), async (req, res, next) => {
  const itemId = Number(req.params.id);
  const { text, is_checked, position } = req.body;
  const originId = req.headers['x-origin-id'];
  const clientMutationId = req.headers['x-client-mutation-id'] || req.body?.clientMutationId || null;

  try {
    const [existingItem] = await req.db.query('SELECT * FROM checklist_items WHERE id = ?', [itemId]);
    if (!existingItem) {
      return res.status(404).json({ error: { message: 'Checklist item not found', code: 'NOT_FOUND' } });
    }
    const isRealToggle = is_checked !== undefined && Boolean(existingItem.is_checked) !== Boolean(is_checked);

    const updates = [];
    const values = [];

    if (text !== undefined) {
      updates.push('text = ?');
      values.push(sanitizePlain(text));
    }
    if (is_checked !== undefined) {
      updates.push('is_checked = ?');
      values.push(is_checked ? 1 : 0);
      if (is_checked && !existingItem.is_checked) {
        updates.push('ticked_at = NOW()', 'ticked_by = ?', 'lifetime_tick_count = lifetime_tick_count + 1');
        values.push(req.user.id);
      }
    }
    if (position !== undefined) {
      updates.push('position = ?');
      values.push(position);
    }

    if (updates.length === 0) {
      return res.status(400).json({ error: { message: 'No fields to update', code: 'BAD_REQUEST' } });
    }

    let updatedItem;
    let card_id, board_id;
    values.push(itemId);

    await req.db.transaction(async (tx) => {
      await tx.execute(
        `UPDATE checklist_items SET ${updates.join(', ')} WHERE id = ?`,
        values
      );

      const [resItem] = await tx.query('SELECT * FROM checklist_items WHERE id = ?', [itemId]);
      updatedItem = resItem;

      const chRes = await tx.query(
        `SELECT c.id as card_id, l.board_id 
         FROM checklist_items ci
         JOIN checklists ch ON ci.checklist_id = ch.id
         JOIN cards c ON ch.card_id = c.id
         JOIN lists l ON c.list_id = l.id
         WHERE ci.id = ?`,
        [itemId]
      );

      if (chRes.length > 0) {
        card_id = chRes[0].card_id;
        board_id = chRes[0].board_id;

        if (text !== undefined && is_checked === undefined) {
          const detailRes = await tx.query(
            `SELECT ch.title as checklist_title, c.title as card_title
             FROM checklist_items ci
             JOIN checklists ch ON ci.checklist_id = ch.id
             JOIN cards c ON ch.card_id = c.id
             WHERE ci.id = ?`,
            [itemId]
          );
          if (detailRes.length > 0) {
            await logActivity(board_id, card_id, req.user.id, 'checklist_item_edited', {
              item_text: sanitizePlain(text),
              checklist_title: detailRes[0].checklist_title
            }, tx);
            await notify({
              db: tx,
              tenantId: req.tenant?.id,
              boardId: board_id,
              cardId: card_id,
              eventType: 'checklist_item.edited',
              actorUserId: req.user.id,
              meta: { itemText: sanitizePlain(text), checklistTitle: detailRes[0].checklist_title, cardTitle: detailRes[0].card_title }
            });
          }
        }

        if (isRealToggle) {
          await logActivity(board_id, card_id, req.user.id, 'checklist_toggled', {
            item_id: itemId,
            item_text: updatedItem.text,
            is_checked: Boolean(is_checked)
          }, tx);

          const detailRes = await tx.query(
            `SELECT ch.id as checklist_id, ch.title as checklist_title, c.title as card_title
             FROM checklist_items ci
             JOIN checklists ch ON ci.checklist_id = ch.id
             JOIN cards c ON ch.card_id = c.id
             WHERE ci.id = ?`,
            [itemId]
          );

          if (detailRes.length > 0) {
            const { checklist_id, checklist_title, card_title } = detailRes[0];
            const eventType = is_checked ? 'checklist_item.completed' : 'checklist_item.reopened';

            await notify(
              {
                eventType,
                actorUserId: req.user.id,
                boardId: board_id,
                cardId: card_id,
                tenantId: req.tenant?.id || null,
                meta: { itemText: updatedItem.text, checklistTitle: checklist_title, cardTitle: card_title }
              },
              tx
            );

            if (is_checked) {
              const countsRes = await tx.query(
                `SELECT COUNT(*) as total, SUM(CASE WHEN is_checked = 1 THEN 1 ELSE 0 END) as checked_count
                 FROM checklist_items WHERE checklist_id = ?`,
                [checklist_id]
              );
              const total = Number(countsRes[0]?.total || 0);
              const checked_count = Number(countsRes[0]?.checked_count || 0);
              if (total > 0 && total === checked_count) {
                await notify({
                  eventType: 'checklist.completed_all',
                  actorUserId: req.user.id,
                  boardId: board_id,
                  cardId: card_id,
                  tenantId: req.tenant?.id || null,
                  meta: { checklistTitle: checklist_title, cardTitle: card_title }
                }, tx);
              }
            }
          }
        }
      }
    });

    if (board_id && card_id) {
      if (is_checked !== undefined) {
        broadcastBoardEvent(
          board_id,
          'checklist_item:toggled',
          {
            itemId,
            is_checked: updatedItem.is_checked,
            cardId: card_id,
            updated_at: updatedItem.updated_at || new Date().toISOString()
          },
          originId,
          req.tenant ? req.tenant.id : null,
          clientMutationId
        );
      }
      const fullCard = await getFullCard(card_id, req.db);
      broadcastBoardEvent(board_id, 'card:updated', { cardId: card_id, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
    }
    await processOutbox(req.db, req.tenant?.id);

    return res.json({ item: updatedItem });
  } catch (err) {
    next(err);
  }
});

// DELETE /api/checklist-items/:id
router.delete('/checklist-items/:id', requireAuth, requirePermission('checklist.edit'), async (req, res, next) => {
  const itemId = Number(req.params.id);
  const originId = req.headers['x-origin-id'];

  try {
    const chRes = await req.db.query(
      `SELECT c.id as card_id, l.board_id, ci.text, ch.title as checklist_title
       FROM checklist_items ci
       JOIN checklists ch ON ci.checklist_id = ch.id
       JOIN cards c ON ch.card_id = c.id
       JOIN lists l ON c.list_id = l.id
       WHERE ci.id = ?`,
      [itemId]
    );

    await req.db.execute('DELETE FROM checklist_items WHERE id = ?', [itemId]);

    if (chRes.length > 0) {
      const { card_id, board_id, text, checklist_title } = chRes[0];
      await logActivity(board_id, card_id, req.user.id, 'checklist_item_deleted', {
        item_text: text,
        checklist_title: checklist_title
      }, req.db);
      const fullCard = await getFullCard(card_id, req.db);
      broadcastBoardEvent(board_id, 'card:updated', { cardId: card_id, card: fullCard }, originId, req.tenant ? req.tenant.id : null);
      await notify({
        db: req.db,
        tenantId: req.tenant?.id,
        boardId: board_id,
        cardId: card_id,
        eventType: 'checklist_item.deleted',
        actorUserId: req.user.id,
        meta: { itemText: text, checklistTitle: checklist_title, cardTitle: fullCard?.title || 'Card' }
      });
    }

    return res.json({ message: 'Checklist item deleted' });
  } catch (err) {
    next(err);
  }
});

// ================================================================
// ================================================================
// CHECK-IN MODEL ENDPOINTS
// ================================================================

// GET /api/cards/:id/checkins
router.get('/:id/checkins', requireAuth, requirePermission('checkin.view'), async (req, res, next) => {
  const cardId = Number(req.params.id);

  try {
    const checkins = await req.db.query(
      `SELECT ci.*, u.name as user_name, u.avatar_url
       FROM check_ins ci
       JOIN users u ON ci.user_id = u.id
       WHERE ci.card_id = ?
       ORDER BY ci.work_date DESC, ci.id DESC`,
      [cardId]
    );

    for (const ci of checkins) {
      const reviews = await req.db.query(
        `SELECT r.*, u.name as reviewer_name, u.avatar_url as reviewer_avatar
         FROM check_in_reviews r
         JOIN users u ON r.reviewer_id = u.id
         WHERE r.check_in_id = ?
         ORDER BY r.created_at ASC`,
        [ci.id]
      );
      ci.reviews = reviews;
    }

    return res.json({ checkins });
  } catch (err) {
    next(err);
  }
});

// POST /api/cards/:id/checkins
router.post('/:id/checkins', requireAuth, requirePermission('checkin.create'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const { did, next_step, blocker, status, progress_pct, evidence_url, attachment_id } = req.body;

  try {
    // 1. Must be assigned to card
    const [isMember] = await req.db.query(
      'SELECT 1 FROM card_members WHERE card_id = ? AND user_id = ?',
      [cardId, req.user.id]
    );
    if (!isMember) {
      return res.status(403).json({
        error: { message: 'You can only submit check-ins on cards assigned to you', code: 'FORBIDDEN' }
      });
    }

    // 2. Server time only (no back-dating)
    const todayServer = new Date().toISOString().slice(0, 10);
    if (req.body.work_date && String(req.body.work_date).trim() !== todayServer) {
      return res.status(400).json({
        error: { message: 'Check-ins cannot be back-dated. Server date must be used.', code: 'CHECKIN_BACKDATING_PROHIBITED' }
      });
    }
    const workDate = todayServer;

    // 3. Sanitize optional note (max 500 chars, no minimum)
    const didText = sanitizePlain(String(did || '').trim()).slice(0, 500);

    // 3b. Blocked requires a note
    const isBlocked = status === 'blocked' || req.body.is_blocked === true;
    const dbStatus = isBlocked ? 'blocked' : (status === 'need_help' ? 'need_help' : 'on_track');
    const blockerText = blocker ? sanitizePlain(String(blocker).trim()).slice(0, 500) : null;
    if (isBlocked && (!blockerText || blockerText.length === 0)) {
      return res.status(400).json({
        error: { message: 'A note is required when marking a check-in as blocked', code: 'BLOCKER_NOTE_REQUIRED' }
      });
    }

    // 4. Next step is optional (no minimum)
    const nextStepText = sanitizePlain(String(next_step || '').trim()).slice(0, 500);

    // 5. Optional progress (no drop blocker rule)
    const progress = Math.min(100, Math.max(0, parseInt(progress_pct, 10) || 0));
    const [prevCheckin] = await req.db.query(
      'SELECT progress_pct FROM check_ins WHERE card_id = ? AND user_id = ? ORDER BY work_date DESC, id DESC LIMIT 1',
      [cardId, req.user.id]
    );

    // 6. Token similarity >= 70% with last 3 check-ins flagged repeat
    const pastCheckins = await req.db.query(
      'SELECT did, next_step FROM check_ins WHERE card_id = ? AND user_id = ? ORDER BY work_date DESC, id DESC LIMIT 3',
      [cardId, req.user.id]
    );
    function tokenize(str) {
      return new Set(String(str || '').toLowerCase().replace(/[^\w\s]/g, ' ').split(/\s+/).filter(w => w.length >= 2));
    }
    const curTokens = tokenize(`${didText} ${nextStepText}`);
    let isRepeat = false;
    for (const past of pastCheckins) {
      const pastTokens = tokenize(`${past.did} ${past.next_step}`);
      let intersection = 0;
      for (const t of curTokens) {
        if (pastTokens.has(t)) intersection++;
      }
      const union = new Set([...curTokens, ...pastTokens]).size;
      if (union > 0 && (intersection / union) >= 0.70) {
        isRepeat = true;
        break;
      }
    }

    // 7. Jumping from < 30% to 100% in one day without evidence flagged
    const prevPct = prevCheckin ? prevCheckin.progress_pct : 0;
    let isUnverifiedJump = false;
    if (prevPct < 30 && progress === 100 && !evidence_url && !attachment_id) {
      isUnverifiedJump = true;
    }

    // 8. Hash original text
    const originalTextHash = crypto.createHash('sha256').update(`${didText}|${nextStepText}|${blockerText || ''}`).digest('hex');

    // 9. Prevent duplicate today (or update if needed)
    const [existingToday] = await req.db.query(
      'SELECT id FROM check_ins WHERE card_id = ? AND user_id = ? AND work_date = ?',
      [cardId, req.user.id, workDate]
    );
    if (existingToday) {
      return res.status(400).json({
        error: { message: 'A check-in for this card has already been submitted today. You can edit it until end of day.', code: 'CHECKIN_ALREADY_EXISTS_TODAY' }
      });
    }

    const checkinFlags = [
      ...(isRepeat ? ['repeat'] : []),
      ...(isUnverifiedJump ? ['unverified_jump'] : [])
    ];
    const ins = await req.db.execute(
      `INSERT INTO check_ins (card_id, user_id, work_date, did, next_step, blocker, status, progress_pct, evidence_url, attachment_id, original_text_hash, flags, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW())`,
      [cardId, req.user.id, workDate, didText, nextStepText, blockerText, dbStatus, progress, evidence_url || null, attachment_id || null, originalTextHash, JSON.stringify(checkinFlags)]
    );

    const [created] = await req.db.query('SELECT * FROM check_ins WHERE id = ?', [ins.insertId]);
    return res.status(201).json({
      checkin: {
        ...created,
        is_repeat: isRepeat,
        flag_repeat: isRepeat ? 1 : 0,
        flags: [
          ...(isRepeat ? ['repeat'] : []),
          ...(isUnverifiedJump ? ['unverified_jump'] : [])
        ]
      }
    });
  } catch (err) {
    next(err);
  }
});

// PATCH /api/cards/:id/checkins/:checkinId
router.patch('/:id/checkins/:checkinId', requireAuth, requirePermission('checkin.create'), async (req, res, next) => {
  const cardId = Number(req.params.id);
  const checkinId = Number(req.params.checkinId);
  const { did, next_step, blocker, status, progress_pct, evidence_url, attachment_id } = req.body;

  try {
    const [ci] = await req.db.query('SELECT * FROM check_ins WHERE id = ? AND card_id = ?', [checkinId, cardId]);
    if (!ci) {
      return res.status(404).json({ error: { message: 'Check-in not found', code: 'NOT_FOUND' } });
    }
    if (Number(ci.user_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: { message: 'Only author can edit check-in', code: 'FORBIDDEN' } });
    }

    const todayServer = new Date().toISOString().slice(0, 10);
    const ciWorkDate = typeof ci.work_date === 'string' ? ci.work_date.slice(0, 10) : new Date(ci.work_date).toISOString().slice(0, 10);
    if (ciWorkDate !== todayServer) {
      return res.status(400).json({
        error: { message: 'Check-ins can only be edited until the end of the day.', code: 'EDIT_WINDOW_EXPIRED' }
      });
    }

    const updates = ['edited_at = NOW()'];
    const values = [];

    // Keep original text on edit
    if (ci.original_did === null) {
      updates.push('original_did = ?', 'original_next_step = ?');
      values.push(ci.did, ci.next_step);
    }

    if (did !== undefined) {
      const didText = sanitizePlain(String(did).trim()).slice(0, 500);
      updates.push('did = ?');
      values.push(didText);
    }
    if (next_step !== undefined) {
      const nextStepText = sanitizePlain(String(next_step).trim()).slice(0, 500);
      updates.push('next_step = ?');
      values.push(nextStepText);
    }
    if (blocker !== undefined) {
      updates.push('blocker = ?');
      values.push(blocker ? sanitizePlain(String(blocker).trim()).slice(0, 500) : null);
    }
    if (status !== undefined || req.body.is_blocked !== undefined) {
      const isBlocked = status === 'blocked' || req.body.is_blocked === true;
      const dbStatus = isBlocked ? 'blocked' : (status === 'need_help' ? 'need_help' : 'on_track');
      updates.push('status = ?');
      values.push(dbStatus);
    }
    if (progress_pct !== undefined) {
      const progress = Math.min(100, Math.max(0, parseInt(progress_pct, 10) || 0));
      updates.push('progress_pct = ?');
      values.push(progress);
    }
    if (evidence_url !== undefined) {
      updates.push('evidence_url = ?');
      values.push(evidence_url ? String(evidence_url).trim() : null);
    }
    if (attachment_id !== undefined) {
      updates.push('attachment_id = ?');
      values.push(attachment_id ? Number(attachment_id) : null);
    }

    values.push(checkinId);
    await req.db.execute(`UPDATE check_ins SET ${updates.join(', ')} WHERE id = ?`, values);

    const [updated] = await req.db.query('SELECT * FROM check_ins WHERE id = ?', [checkinId]);
    return res.json({ checkin: updated });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
