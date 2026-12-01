// server/src/scripts/backfillCardStageDates.js
// Reconstructs todo_at, in_progress_at, review_at, and completed_at for all existing cards
// using activity_log move history (in chronological order with backward-move reset rules),
// falling back to card.created_at for earlier stages when no move log exists.

const mysql = require('mysql2/promise');
require('dotenv').config();

function classifyListName(name, isDoneList = false) {
  if (isDoneList) return 'done';
  const n = String(name || '').trim().toLowerCase();
  if (['to do', 'todo', 'to-do', 'backlog'].includes(n)) return 'todo';
  if (['in progress', 'in-progress', 'doing', 'wip'].includes(n)) return 'in_progress';
  if (['review', 'in review', 'in-review', 'qa'].includes(n)) return 'review';
  if (['done', 'completed', 'finished', 'closed', 'archive', 'archived'].includes(n)) return 'done';
  return null;
}

function toMysqlDatetime(val) {
  if (!val) return null;
  const d = val instanceof Date ? val : new Date(val);
  if (isNaN(d.getTime())) return null;
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

async function backfillDatabase(conn, dbName) {
  const [cols] = await conn.query(`SHOW COLUMNS FROM \`${dbName}\`.cards LIKE 'todo_at'`);
  if (cols.length === 0) {
    console.log(`[SKIP] ${dbName}: missing todo_at column`);
    return 0;
  }

  const [cards] = await conn.query(`
    SELECT c.id, c.list_id, c.created_at, c.todo_at, c.in_progress_at, c.review_at, c.completed_at,
           l.name AS list_name, l.is_done_list
    FROM \`${dbName}\`.cards c
    JOIN \`${dbName}\`.lists l ON c.list_id = l.id
  `);

  const [logs] = await conn.query(`
    SELECT card_id, action_type, meta_json, created_at
    FROM \`${dbName}\`.activity_log
    WHERE action_type IN ('created_card', 'moved_card') AND card_id IS NOT NULL
    ORDER BY created_at ASC, id ASC
  `);

  const logsByCard = new Map();
  for (const row of logs) {
    if (!logsByCard.has(row.card_id)) logsByCard.set(row.card_id, []);
    logsByCard.get(row.card_id).push(row);
  }

  let updatedCount = 0;

  for (const card of cards) {
    const cardLogs = logsByCard.get(card.id) || [];
    let todoAt = null;
    let inProgressAt = null;
    let reviewAt = null;
    let completedAt = null;

    for (const ev of cardLogs) {
      let meta = {};
      try {
        meta = typeof ev.meta_json === 'string' ? JSON.parse(ev.meta_json) : (ev.meta_json || {});
      } catch {}

      if (ev.action_type === 'created_card') {
        const initStage = classifyListName(meta.list_name || meta.to);
        if (initStage === 'todo' || !initStage) todoAt = ev.created_at;
        else if (initStage === 'in_progress') inProgressAt = ev.created_at;
        else if (initStage === 'review') reviewAt = ev.created_at;
        else if (initStage === 'done') completedAt = ev.created_at;
      } else if (ev.action_type === 'moved_card') {
        const fromStage = classifyListName(meta.from);
        const toStage = classifyListName(meta.to);
        if (toStage === 'todo') {
          todoAt = ev.created_at;
          inProgressAt = null;
          reviewAt = null;
          completedAt = null;
        } else if (toStage === 'in_progress') {
          if (fromStage === 'review' || fromStage === 'done') {
            reviewAt = null;
            completedAt = null;
            inProgressAt = inProgressAt || ev.created_at;
          } else {
            inProgressAt = ev.created_at;
          }
        } else if (toStage === 'review') {
          if (fromStage === 'done') {
            completedAt = null;
          }
          reviewAt = ev.created_at;
        } else if (toStage === 'done') {
          completedAt = ev.created_at;
        }
      }
    }

    // Reconcile with card's current list stage and preserve any missing earlier stages using created_at
    const currentStage = classifyListName(card.list_name, Boolean(card.is_done_list));
    if (currentStage === 'todo') {
      todoAt = todoAt || card.todo_at || card.created_at;
      inProgressAt = null;
      reviewAt = null;
      completedAt = null;
    } else if (currentStage === 'in_progress') {
      todoAt = todoAt || card.todo_at || card.created_at;
      inProgressAt = inProgressAt || card.in_progress_at || card.created_at;
      reviewAt = null;
      completedAt = null;
    } else if (currentStage === 'review') {
      todoAt = todoAt || card.todo_at || card.created_at;
      inProgressAt = inProgressAt || card.in_progress_at || card.created_at;
      reviewAt = reviewAt || card.review_at || card.created_at;
      completedAt = null;
    } else if (currentStage === 'done') {
      todoAt = todoAt || card.todo_at || card.created_at;
      inProgressAt = inProgressAt || card.in_progress_at || card.created_at;
      reviewAt = reviewAt || card.review_at || card.created_at;
      completedAt = completedAt || card.completed_at || card.created_at;
    } else {
      todoAt = todoAt || card.todo_at || card.created_at;
      inProgressAt = inProgressAt || card.in_progress_at || null;
      reviewAt = reviewAt || card.review_at || null;
      completedAt = completedAt || card.completed_at || null;
    }

    await conn.query(
      `UPDATE \`${dbName}\`.cards
       SET todo_at = ?, in_progress_at = ?, review_at = ?, completed_at = ?
       WHERE id = ?`,
      [
        toMysqlDatetime(todoAt),
        toMysqlDatetime(inProgressAt),
        toMysqlDatetime(reviewAt),
        toMysqlDatetime(completedAt),
        card.id
      ]
    );
    updatedCount++;
  }

  return updatedCount;
}

(async () => {
  const conn = await mysql.createConnection({
    host: process.env.MYSQL_HOST || '127.0.0.1',
    port: Number(process.env.MYSQL_PORT || 3306),
    user: process.env.MYSQL_USER || 'root',
    password: process.env.MYSQL_PASSWORD || ''
  });

  try {
    const singleDb = process.env.MYSQL_DATABASE || 'pm_dev_single';
    const [singleExists] = await conn.query('SHOW DATABASES LIKE ?', [singleDb]);
    if (singleExists.length > 0) {
      const count = await backfillDatabase(conn, singleDb);
      console.log(`[BACKFILL] ${singleDb}: updated ${count} card(s)`);
    }

    const [tenantDbs] = await conn.query("SHOW DATABASES LIKE 'pm_t_%'");
    for (const row of tenantDbs) {
      const dbName = Object.values(row)[0];
      const count = await backfillDatabase(conn, dbName);
      console.log(`[BACKFILL] ${dbName}: updated ${count} card(s)`);
    }
  } finally {
    await conn.end();
  }
})();
