// server/src/services/reportIntegrityService.js
// Shared Report Integrity & Anti-Automation service:
// - Canonical SQL filter helpers (single source of truth for all metrics)
// - Role bucket resolution (team_member | qa | pm_admin_owner)
// - Gateway per-user + per-operation + per-board velocity limiter
// - General /api/secure abuse limiter
// - Card provenance extraction & risk scoring

const crypto = require('crypto');
const config = require('../config/reportIntegrity');
const { isCompanyOwner } = require('../utils/syncCompanyOwners');
const { getMasterDb } = require('./tenantPools');

function getMode() {
  return config.mode || 'log_only';
}

function isEnforceMode() {
  return getMode() === 'enforce';
}

function isExclusionsEnforced() {
  return Boolean(config.rollout?.enforceExclusions);
}

function isVelocityEnforced() {
  return Boolean(config.rollout?.enforceVelocity);
}

function isNonceEnforced() {
  return Boolean(config.rollout?.enforceNonceAndTelemetry);
}

function isCompletionCreditEnforced() {
  return getMode() === 'enforce' && Boolean(config.completionCredit?.enforce);
}

function isInNonceGracePeriod() {
  const days = Number(config.composerNonce?.gracePeriodDays ?? 7);
  if (days <= 0) return false;
  if (!config.composerNonce?.graceDeployedAt) return true;
  const deployedAt = Date.parse(config.composerNonce.graceDeployedAt);
  if (!Number.isFinite(deployedAt)) return true;
  return (Date.now() - deployedAt) < days * 24 * 60 * 60 * 1000;
}

function isEnabled() {
  return getMode() !== 'off';
}

function isTestBypassRequest(req) {
  if (process.env.NODE_ENV === 'production') return false;
  if (config.testBypass.enabled) return true;
  if (!req || !req.headers) return false;
  const headerVal = req.headers[config.testBypass.headerName];
  if (!headerVal || !config.testBypass.secret) return false;
  try {
    const [tsStr, sig] = String(headerVal).split('.');
    if (!tsStr || !sig) return false;
    const ts = Number(tsStr);
    if (!Number.isFinite(ts) || Math.abs(Date.now() - ts) > 5 * 60 * 1000) return false;
    const expected = crypto.createHmac('sha256', config.testBypass.secret).update(tsStr).digest('hex');
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
  } catch (_) {
    return false;
  }
}

/**
 * Canonical SQL predicate for report-counted cards.
 * Every report, dashboard KPI, progress ring, team workload, QA raised, and activity metric
 * MUST use this helper so metrics can never diverge.
 */
function sqlCardCountsInReports(cardAlias = 'c') {
  return `${cardAlias}.counts_in_reports = 1`;
}

/**
 * Canonical SQL predicate for completion credit (Part F):
 * Only count a completion when the card counts_in_reports = 1 AND:
 * - it existed at least 15 minutes before completion, OR
 * - it was assigned to the user by someone else (or completed by someone other than creator).
 *
 * In log_only mode, returns only counts_in_reports = 1 so historical numbers remain untouched.
 */
function sqlCompletionCredit(cardAlias = 'c') {
  if (!isCompletionCreditEnforced()) {
    return `${cardAlias}.counts_in_reports = 1`;
  }
  const minMins = Number(config.completionCredit?.minAgeMinutes || 15);
  return `(${cardAlias}.counts_in_reports = 1 AND (
    TIMESTAMPDIFF(MINUTE, ${cardAlias}.created_at, COALESCE(${cardAlias}.completed_at, NOW())) >= ${minMins}
    OR EXISTS (
      SELECT 1 FROM card_members cm_cc
      WHERE cm_cc.card_id = ${cardAlias}.id
        AND cm_cc.assigned_by_user_id IS NOT NULL
        AND cm_cc.assigned_by_user_id != cm_cc.user_id
    )
    OR (${cardAlias}.completed_by IS NOT NULL AND ${cardAlias}.created_by IS NOT NULL AND ${cardAlias}.completed_by != ${cardAlias}.created_by)
  ))`;
}

/**
 * Resolve user's integrity role bucket: 'qa' | 'pm_admin_owner' | 'team_member'
 * Condition 3: The role of the workspace where the action happens MUST win.
 * Fallback applies ONLY to genuine company-level PM/Admin/Owner roles, never to a role in another workspace.
 */
async function resolveUserIntegrityRole(user, workspaceId, db) {
  if (!user) return 'team_member';
  if (user.is_tester === 1 || user.is_tester === true) {
    return 'qa';
  }

  if (db && user.id) {
    try {
      const uRows = await db.query('SELECT is_tester FROM users WHERE id = ? LIMIT 1', [user.id]);
      if (uRows[0] && (uRows[0].is_tester === 1 || uRows[0].is_tester === true)) {
        return 'qa';
      }

      if (workspaceId) {
        const wmRows = await db.query(
          `SELECT COALESCE(r.name, wm.role) AS role_name
           FROM workspace_members wm
           LEFT JOIN roles r ON wm.role_id = r.id
           WHERE wm.workspace_id = ? AND wm.user_id = ?
           LIMIT 1`,
          [Number(workspaceId), Number(user.id)]
        );
        if (wmRows[0]) {
          const wsRole = String(wmRows[0].role_name || '').toLowerCase();
          if (wsRole.includes('owner') || wsRole.includes('admin') || wsRole.includes('manager') || wsRole === 'pm') {
            return 'pm_admin_owner';
          }
          if (wsRole.includes('qa') || wsRole.includes('tester')) {
            return 'qa';
          }
          // Workspace role explicitly exists and is Team Member / Viewer / etc. — it WINS.
          return 'team_member';
        }
      }

      // No workspace-specific row: only genuine company-level Owner/Admin/PM qualifies
      if (await isCompanyOwner(db, Number(user.id))) {
        return 'pm_admin_owner';
      }
    } catch (_) {
      // Fallback safely to team_member
    }
  }

  const companyRole = String(user.company_role || '').toLowerCase();
  if (['owner', 'admin', 'company_admin', 'super_admin'].includes(companyRole)) {
    return 'pm_admin_owner';
  }
  if (['qa', 'tester'].includes(companyRole)) {
    return 'qa';
  }

  return 'team_member';
}

function hashUserAgent(ua) {
  if (!ua) return null;
  return crypto.createHash('sha256').update(String(ua)).digest('hex').slice(0, 64);
}

function extractClientIp(req) {
  const fwd = req?.headers?.['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim().slice(0, 64);
  return String(req?.ip || req?.socket?.remoteAddress || '').slice(0, 64) || null;
}

/**
 * General /api/secure abuse protection (Amendment 1, DB-backed via rate_limits).
 */
async function checkGeneralSecureRateLimit(req) {
  const cfg = config.generalSecureRateLimit;
  if (!cfg?.enabled || isTestBypassRequest(req)) {
    return { allowed: true };
  }
  const windowMs = cfg.windowMs || 60000;
  const maxReq = cfg.maxRequests || 300;
  const ip = extractClientIp(req) || 'unknown';
  const limiterKey = `ri_sec:${ip}`;
  try {
    const db = getMasterDb();
    const now = Date.now();
    const resetAt = new Date(now + windowMs);
    await db.execute(
      `INSERT INTO rate_limits (limiter_key, hits, reset_at)
       VALUES (?, 1, ?)
       ON DUPLICATE KEY UPDATE
         hits = IF(reset_at <= NOW(3), 1, hits + 1),
         reset_at = IF(reset_at <= NOW(3), VALUES(reset_at), reset_at)`,
      [limiterKey, resetAt]
    );
    const rows = await db.query(
      'SELECT hits, reset_at FROM rate_limits WHERE limiter_key = ? LIMIT 1',
      [limiterKey]
    );
    const row = rows[0];
    if (row && Number(row.hits) > maxReq) {
      const retryAfterSeconds = Math.max(1, Math.ceil((new Date(row.reset_at).getTime() - now) / 1000));
      return { allowed: false, retryAfterSeconds };
    }
  } catch (err) {
    console.error('[REPORT-INTEGRITY] General rate-limit DB error (failing open):', err.message);
  }
  return { allowed: true };
}

/**
 * Record an integrity event to report_integrity_events (best-effort, non-fatal).
 */
async function recordIntegrityEvent(db, event) {
  if (!db) return;
  try {
    await db.execute(
      `INSERT INTO report_integrity_events
         (workspace_id, board_id, card_id, user_id, event_type, operation, rule_name, action_taken, would_block, would_exclude, risk_score, details)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        event.workspaceId || null,
        event.boardId || null,
        event.cardId || null,
        event.userId || null,
        event.eventType,
        event.operation || null,
        event.ruleName || null,
        event.actionTaken || 'logged',
        event.wouldBlock ? 1 : 0,
        event.wouldExclude ? 1 : 0,
        Number(event.riskScore || 0),
        event.details ? JSON.stringify(event.details) : null,
      ]
    );
  } catch (err) {
    console.warn('[REPORT-INTEGRITY] Failed to record integrity event:', err.message);
  }
}

/**
 * Gateway-level velocity gate for cards.create and cards.copy (Amendments 1, 2, 5).
 * Runs after decrypt + auth, keyed per user + per operation + per board.
 * In log_only mode: logs velocity_shadow events, never blocks.
 * In enforce mode: returns { allowed: false, status: 429, retryAfterSeconds, ... }.
 */
async function checkGatewayVelocity(ctx, operation, data) {
  if (!isEnabled()) return { allowed: true };
  if (!['cards.create', 'cards.copy'].includes(operation)) return { allowed: true };
  if (!ctx?.user?.id || isTestBypassRequest(ctx.req)) return { allowed: true };

  const tenantKey = ctx.tenant?.id || 'dev';
  const userId = Number(ctx.user.id);
  const db = ctx.db;

  // Resolve boardId & workspaceId if only list_id was passed
  let boardId = ctx.projectId ? Number(ctx.projectId) : null;
  let workspaceId = ctx.workspaceId ? Number(ctx.workspaceId) : null;
  if (!boardId && data?.list_id && db) {
    try {
      const lRows = await db.query(
        'SELECT l.board_id, b.workspace_id FROM lists l JOIN boards b ON l.board_id = b.id WHERE l.id = ? LIMIT 1',
        [Number(data.list_id)]
      );
      if (lRows[0]) {
        boardId = Number(lRows[0].board_id);
        workspaceId = workspaceId || Number(lRows[0].workspace_id);
      }
    } catch (_) { }
  }

  const roleBucket = await resolveUserIntegrityRole(ctx.user, workspaceId, db);
  const limits = config.velocityLimits.roles[roleBucket] || config.velocityLimits.roles.team_member;

  try {
    // Check DB-backed active cooldown (shared across processes & survives restarts)
    const enforceVel = isVelocityEnforced();
    if (db) {
      const cdRows = await db.query(
        `SELECT until_at, breach_count FROM report_integrity_cooldowns
         WHERE user_id = ? AND operation = ? AND until_at > NOW(3)
         LIMIT 1`,
        [userId, operation]
      );
      if (cdRows[0]) {
        const retryAfterSeconds = Math.max(1, Math.ceil((new Date(cdRows[0].until_at).getTime() - Date.now()) / 1000));
        await recordIntegrityEvent(db, {
          workspaceId,
          boardId,
          userId,
          eventType: enforceVel ? 'velocity_breach' : 'velocity_shadow',
          operation,
          ruleName: 'cooldown_active',
          actionTaken: enforceVel ? 'blocked' : 'logged',
          wouldBlock: true,
          details: { roleBucket, retryAfterSeconds, breachCount: Number(cdRows[0].breach_count || 1) },
        });
        if (enforceVel) {
          return {
            allowed: false,
            status: 429,
            retryAfterSeconds,
            code: 'VELOCITY_COOLDOWN',
            message: "You're adding cards very quickly. Please wait a moment and try again",
          };
        }
      }
    }

    let user2m = 0;
    let user1h = 0;
    let board2m = 0;
    let board1h = 0;
    if (db) {
      const cntRows = await db.query(
        `SELECT
           SUM(CASE WHEN created_at >= DATE_SUB(NOW(3), INTERVAL 2 MINUTE) THEN 1 ELSE 0 END) AS u2m,
           COUNT(*) AS u1h,
           SUM(CASE WHEN board_id = ? AND created_at >= DATE_SUB(NOW(3), INTERVAL 2 MINUTE) THEN 1 ELSE 0 END) AS b2m,
           SUM(CASE WHEN board_id = ? THEN 1 ELSE 0 END) AS b1h
         FROM report_integrity_velocity_hits
         WHERE user_id = ? AND operation = ? AND created_at >= DATE_SUB(NOW(3), INTERVAL 1 HOUR)`,
        [boardId || -1, boardId || -1, userId, operation]
      );
      user2m = Number(cntRows[0]?.u2m || 0);
      user1h = Number(cntRows[0]?.u1h || 0);
      board2m = boardId ? Number(cntRows[0]?.b2m || 0) : 0;
      board1h = boardId ? Number(cntRows[0]?.b1h || 0) : 0;
    }

    const breached2m = user2m >= limits.per2Min || board2m >= limits.per2Min;
    const breached1h = user1h >= limits.perHour || board1h >= limits.perHour;

    if (breached2m || breached1h) {
      let breaches24h = 0;
      if (db) {
        try {
          const bRows = await db.query(
            `SELECT COUNT(*) AS cnt FROM report_integrity_events
             WHERE user_id = ? AND event_type IN ('velocity_breach', 'velocity_shadow')
               AND created_at >= DATE_SUB(NOW(), INTERVAL ? HOUR)`,
            [userId, config.velocityLimits.breachWindowHours || 24]
          );
          breaches24h = Number(bRows[0]?.cnt || 0);
        } catch (_) { }
      }

      const cooldownSchedule = config.velocityLimits.cooldownSeconds || [120, 900, 3600];
      const cooldownIdx = Math.min(breaches24h, cooldownSchedule.length - 1);
      const retryAfterSeconds = cooldownSchedule[cooldownIdx];

      if (enforceVel && db) {
        const untilAt = new Date(Date.now() + retryAfterSeconds * 1000);
        await db.execute(
          `INSERT INTO report_integrity_cooldowns (user_id, operation, until_at, breach_count)
           VALUES (?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE until_at = VALUES(until_at), breach_count = VALUES(breach_count)`,
          [userId, operation, untilAt, breaches24h + 1]
        );
      }

      await recordIntegrityEvent(db, {
        workspaceId,
        boardId,
        userId,
        eventType: enforceVel ? 'velocity_breach' : 'velocity_shadow',
        operation,
        ruleName: breached2m ? 'velocity_2min' : 'velocity_1hour',
        actionTaken: enforceVel ? 'blocked' : 'logged',
        wouldBlock: true,
        details: {
          roleBucket,
          user2m,
          user1h,
          board2m,
          board1h,
          limits,
          breaches24h: breaches24h + 1,
          retryAfterSeconds,
        },
      });

      if (enforceVel) {
        return {
          allowed: false,
          status: 429,
          retryAfterSeconds,
          code: 'VELOCITY_LIMIT_EXCEEDED',
          message: "You're adding cards very quickly. Please wait a moment and try again",
        };
      }
    }

    // Record this hit in DB (and opportunistically prune hits > 2 hours old)
    if (db) {
      await db.execute(
        `INSERT INTO report_integrity_velocity_hits (user_id, operation, board_id, created_at)
         VALUES (?, ?, ?, NOW(3))`,
        [userId, operation, boardId || null]
      );
      if (Math.random() < 0.05) {
        db.execute(
          'DELETE FROM report_integrity_velocity_hits WHERE created_at < DATE_SUB(NOW(3), INTERVAL 2 HOUR)'
        ).catch(() => { });
      }
    }
  } catch (err) {
    console.error('[REPORT-INTEGRITY] Velocity DB error (failing open):', err.message);
  }

  return {
    allowed: true,
    roleBucket,
    boardId,
    workspaceId,
  };
}

/**
 * Issue a single-use composer interaction nonce (Condition 5).
 */
async function issueComposerNonce(db, { userId, sessionId, boardId }) {
  const nonce = crypto.randomBytes(24).toString('hex');
  const ttlMs = Number(config.composerNonce?.ttlMs || 15 * 60 * 1000);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMs);
  await db.execute(
    `INSERT INTO composer_nonces (nonce, user_id, session_id, board_id, issued_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [nonce, Number(userId), String(sessionId || 'default'), Number(boardId), now, expiresAt]
  );
  return { nonce, expires_at: expiresAt.toISOString(), ttl_ms: ttlMs };
}

/**
 * Verify and consume a composer interaction nonce (Conditions 5 & 6).
 * - Hard-rejects only when submit < 500ms after issue (when nonce enforcement is on).
 * - Between 500ms and 1500ms, adds risk score without rejecting.
 * - During 7-day grace period, missing nonce is allowed and excluded from reports (when enforced) or logged.
 */
async function verifyAndConsumeComposerNonce(db, { nonce, userId, sessionId, boardId, workspaceId, req }) {
  if (!isEnabled() || isTestBypassRequest(req)) {
    return { rejected: false, riskBoost: 0, flags: [], excludeReason: null };
  }

  const enforceNonce = isNonceEnforced();
  const inGrace = isInNonceGracePeriod();

  if (!nonce) {
    if (inGrace) {
      await recordIntegrityEvent(db, {
        workspaceId,
        boardId,
        userId,
        eventType: enforceNonce ? 'nonce_grace_exclude' : 'nonce_shadow',
        operation: 'cards.create',
        ruleName: 'missing_nonce_grace',
        actionTaken: enforceNonce ? 'excluded' : 'logged',
        wouldExclude: true,
        details: { inGrace: true },
      });
      return {
        rejected: false,
        riskBoost: 15,
        flags: [enforceNonce ? 'missing_nonce_grace' : 'shadow_would_exclude:missing_nonce'],
        excludeReason: enforceNonce ? 'missing_nonce' : null,
      };
    }

    await recordIntegrityEvent(db, {
      workspaceId,
      boardId,
      userId,
      eventType: enforceNonce ? 'nonce_rejected' : 'nonce_shadow',
      operation: 'cards.create',
      ruleName: 'missing_nonce',
      actionTaken: enforceNonce ? 'blocked' : 'logged',
      wouldBlock: true,
      details: { inGrace: false },
    });
    if (enforceNonce) {
      return {
        rejected: true,
        status: 403,
        code: 'MISSING_COMPOSER_NONCE',
        message: 'Card creation requires a valid composer session nonce.',
      };
    }
    return { rejected: false, riskBoost: 25, flags: ['shadow_would_block:missing_nonce'], excludeReason: null };
  }

  const rows = await db.query(
    `SELECT id, user_id, session_id, board_id, issued_at, expires_at, used_at
     FROM composer_nonces
     WHERE nonce = ?
     LIMIT 1`,
    [String(nonce)]
  );

  const row = rows[0];
  const sessionMismatch = row && sessionId && row.session_id && row.session_id !== String(sessionId);
  const invalid = !row || Number(row.user_id) !== Number(userId) || Number(row.board_id) !== Number(boardId) || sessionMismatch || row.used_at !== null || new Date(row.expires_at).getTime() < Date.now();

  if (invalid) {
    await recordIntegrityEvent(db, {
      workspaceId,
      boardId,
      userId,
      eventType: enforceNonce ? 'nonce_rejected' : 'nonce_shadow',
      operation: 'cards.create',
      ruleName: 'invalid_or_reused_nonce',
      actionTaken: enforceNonce ? 'blocked' : 'logged',
      wouldBlock: true,
      details: { found: Boolean(row), used: Boolean(row?.used_at), expired: row ? new Date(row.expires_at).getTime() < Date.now() : null },
    });
    if (enforceNonce) {
      return {
        rejected: true,
        status: 403,
        code: 'INVALID_COMPOSER_NONCE',
        message: 'Composer nonce is invalid, expired, or already used.',
      };
    }
    return { rejected: false, riskBoost: 30, flags: ['shadow_would_block:invalid_nonce'], excludeReason: null };
  }

  // Consume atomically
  const upd = await db.execute(
    'UPDATE composer_nonces SET used_at = NOW(3) WHERE id = ? AND used_at IS NULL',
    [row.id]
  );
  if (upd.affectedRows === 0) {
    if (enforceNonce) {
      return {
        rejected: true,
        status: 403,
        code: 'REUSED_COMPOSER_NONCE',
        message: 'Composer nonce has already been used.',
      };
    }
    return { rejected: false, riskBoost: 30, flags: ['shadow_would_block:reused_nonce'], excludeReason: null };
  }

  const elapsedMs = Date.now() - new Date(row.issued_at).getTime();
  const hardRejectMs = Number(config.composerNonce?.hardRejectMs ?? 500);
  const riskPenaltyMs = Number(config.composerNonce?.riskPenaltyMs ?? 1500);

  if (elapsedMs < hardRejectMs) {
    await recordIntegrityEvent(db, {
      workspaceId,
      boardId,
      userId,
      eventType: enforceNonce ? 'nonce_rejected' : 'nonce_shadow',
      operation: 'cards.create',
      ruleName: 'nonce_under_500ms',
      actionTaken: enforceNonce ? 'blocked' : 'logged',
      wouldBlock: true,
      details: { elapsedMs, hardRejectMs },
    });
    if (enforceNonce) {
      return {
        rejected: true,
        status: 403,
        code: 'NONCE_TOO_FAST',
        message: 'Submission occurred too quickly after opening composer.',
      };
    }
    return { rejected: false, riskBoost: 45, flags: ['shadow_would_block:nonce_under_500ms'], excludeReason: null };
  }

  if (elapsedMs < riskPenaltyMs) {
    return { rejected: false, riskBoost: 35, flags: ['fast_nonce_500_1500ms'], excludeReason: null };
  }

  return { rejected: false, riskBoost: 0, flags: [], excludeReason: null };
}

/**
 * Compute initial card provenance & risk signals at creation/copy time.
 * Never stores typed text or keystroke content.
 * Paste, password managers, voice dictation, and accessibility tools are treated as NORMAL.
 */
function buildCardProvenance(req, source = 'ui', nonceResult = null) {
  const ip = extractClientIp(req);
  const uaHash = hashUserAgent(req?.headers?.['user-agent']);
  const telemetry = req?.body?._integrity_signals || req?.body?.integrity_signals || null;

  const flags = [];
  let riskScore = 0;
  let creationDurationMs = null;

  if (telemetry && typeof telemetry === 'object') {
    if (Number.isFinite(Number(telemetry.composer_open_to_submit_ms))) {
      creationDurationMs = Math.max(0, Math.min(3600000, Math.round(Number(telemetry.composer_open_to_submit_ms))));
      if (creationDurationMs < 500) {
        riskScore += 40;
        flags.push('fast_submit_under_500ms');
      } else if (creationDurationMs < 1500) {
        riskScore += 25;
        flags.push('fast_submit_500_1500ms');
      }
    }
    if (telemetry.webdriver === true) {
      riskScore += 45;
      flags.push('navigator_webdriver');
    }
    if (telemetry.automation_globals === true) {
      riskScore += 45;
      flags.push('automation_globals');
    }
    if (telemetry.cdp_artifacts === true) {
      riskScore += 35;
      flags.push('cdp_artifacts');
    }
    if (telemetry.headless === true) {
      riskScore += 30;
      flags.push('headless_indicators');
    }
    // Treat paste / dictation / accessibility as normal: never penalize when pasted === true
    if (telemetry.pasted === true) {
      flags.push('pasted_input');
    } else if (telemetry.programmatic_fill === true && telemetry.trusted_input === false) {
      riskScore += 25;
      flags.push('untrusted_programmatic_fill');
    }
    if (telemetry.pointer_events_count === 0 && telemetry.key_events_count === 0 && telemetry.pasted !== true) {
      riskScore += 15;
      flags.push('zero_interaction_events');
    }
  } else {
    riskScore = Number(config.riskScoring.missingTelemetryScore || 20);
    flags.push('missing_telemetry');
  }

  if (nonceResult) {
    riskScore += Number(nonceResult.riskBoost || 0);
    if (Array.isArray(nonceResult.flags)) {
      flags.push(...nonceResult.flags);
    }
  }

  riskScore = Math.max(0, Math.min(100, riskScore));

  let countsInReports = 1;
  let exclusionReason = null;
  if (nonceResult?.excludeReason) {
    countsInReports = 0;
    exclusionReason = nonceResult.excludeReason;
  } else if (source === 'duplicate' && config.selfCheck.rules.duplicateSource.enabled) {
    if (isExclusionsEnforced()) {
      countsInReports = 0;
      exclusionReason = 'duplicate_source';
    } else {
      flags.push('shadow_would_exclude:duplicate_source');
    }
  }

  return {
    source,
    creationDurationMs,
    riskScore,
    riskFlags: flags,
    countsInReports,
    exclusionReason,
    createdIp: ip,
    createdUaHash: uaHash,
  };
}

const EXCLUSION_REASON_LABELS = {
  burst_creation: 'Created too quickly after the previous card',
  near_duplicate_title: 'Very similar to another card created recently',
  daily_cap_exceeded: 'Daily report credit limit reached',
  duplicate_source: 'Duplicated from an existing card',
  self_created_self_completed: 'Created and completed in a single quick step',
  untouched_bulk_done: 'Bulk-completed without intermediate updates',
  template_structure: 'Matches a repeated card pattern',
  high_risk_score: 'Flagged for unusual submission timing',
  missing_nonce: 'Submitted without an active composer session',
};

function getExclusionReasonLabel(reason) {
  if (!reason) return null;
  return EXCLUSION_REASON_LABELS[reason] || 'Excluded from report metrics';
}

async function verifyTurnstileToken(token, remoteIp) {
  const secretKey = config.turnstile?.secretKey;
  if (!secretKey || !token) return false;
  try {
    const body = new URLSearchParams({
      secret: secretKey,
      response: String(token),
      ...(remoteIp ? { remoteip: String(remoteIp) } : {}),
    });
    const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });
    if (!resp.ok) return false;
    const json = await resp.json();
    return Boolean(json?.success);
  } catch (_) {
    return false;
  }
}

/**
 * Part D: Adaptive Challenge (Turnstile or cooldown fallback).
 * Triggers only when riskScore >= 60 OR user hits 2+ velocity breaches in 24h.
 */
async function evaluateAdaptiveChallenge(db, { userId, workspaceId, boardId, riskScore, turnstileToken, remoteIp, req }) {
  if (!isEnabled() || isTestBypassRequest(req)) {
    return { blocked: false };
  }

  const riskThresh = Number(config.riskScoring?.challengeThreshold ?? 60);
  const breachThresh = Number(config.riskScoring?.challengeBreachThreshold24h ?? 2);

  let breaches24h = 0;
  if (db && userId) {
    try {
      const bRows = await db.query(
        `SELECT COUNT(*) AS cnt FROM report_integrity_events
         WHERE user_id = ? AND event_type IN ('velocity_breach', 'velocity_shadow')
           AND created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)`,
        [Number(userId)]
      );
      breaches24h = Number(bRows[0]?.cnt || 0);
    } catch (_) { }
  }

  const triggered = Number(riskScore || 0) >= riskThresh || breaches24h >= breachThresh;
  if (!triggered) {
    return { blocked: false };
  }

  const siteKey = config.turnstile?.siteKey;
  const secretKey = config.turnstile?.secretKey;
  const turnstileConfigured = Boolean(siteKey && secretKey);

  if (turnstileConfigured) {
    if (!turnstileToken) {
      await recordIntegrityEvent(db, {
        workspaceId,
        boardId,
        userId,
        eventType: 'challenge_triggered',
        operation: 'cards.create',
        ruleName: Number(riskScore) >= riskThresh ? 'risk_threshold' : 'breach_threshold',
        actionTaken: 'challenged',
        riskScore: Number(riskScore || 0),
        details: { breaches24h },
      });
      return {
        blocked: true,
        status: 403,
        code: 'TURNSTILE_REQUIRED',
        siteKey,
        message: 'Quick verification needed before creating this card.',
      };
    }

    const ok = await verifyTurnstileToken(turnstileToken, remoteIp);
    if (!ok) {
      return {
        blocked: true,
        status: 403,
        code: 'TURNSTILE_INVALID',
        siteKey,
        message: 'Verification failed. Please try again.',
      };
    }
    return { blocked: false };
  }

  // Fallback to cooldown when Turnstile is not configured (only when exclusions/velocity are enforced)
  if (isExclusionsEnforced() || isVelocityEnforced()) {
    const cooldownSec = Number(config.turnstile?.fallbackCooldownSeconds ?? 120);
    await recordIntegrityEvent(db, {
      workspaceId,
      boardId,
      userId,
      eventType: 'challenge_triggered',
      operation: 'cards.create',
      ruleName: 'turnstile_fallback_cooldown',
      actionTaken: 'blocked',
      wouldBlock: true,
      riskScore: Number(riskScore || 0),
      details: { breaches24h, cooldownSec },
    });
    return {
      blocked: true,
      status: 429,
      retryAfterSeconds: cooldownSec,
      code: 'CHALLENGE_COOLDOWN',
      message: "You're adding cards very quickly. Please wait a moment and try again",
    };
  }

  return { blocked: false };
}

module.exports = {
  getMode,
  isEnforceMode,
  isExclusionsEnforced,
  isVelocityEnforced,
  isNonceEnforced,
  isCompletionCreditEnforced,
  isInNonceGracePeriod,
  isEnabled,
  isTestBypassRequest,
  sqlCardCountsInReports,
  sqlCompletionCredit,
  resolveUserIntegrityRole,
  checkGeneralSecureRateLimit,
  checkGatewayVelocity,
  issueComposerNonce,
  verifyAndConsumeComposerNonce,
  buildCardProvenance,
  recordIntegrityEvent,
  getExclusionReasonLabel,
  evaluateAdaptiveChallenge,
  verifyTurnstileToken,
};
