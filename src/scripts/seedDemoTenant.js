// server/src/scripts/seedDemoTenant.js
// Idempotent, strictly local-only demo tenant seeder for "Northwind Delivery Studio" (slug: northwind).
// Never touches any other tenant. Stores generated credentials ONLY in gitignored scripts/demo/.demo-credentials.local.json.

const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });

const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const { migrateMaster, migrateSingleTenant } = require('../db/migrator');
const { syncPermissionCatalog } = require('../rbac/catalogSync');
const storage = require('../storage');
const {
  assertSafeLocalEnvironment,
  DEMO_SLUG,
  DEMO_TENANT_DB
} = require('./teardownDemoTenant');

const DEMO_COMPANY_NAME = 'Northwind Delivery Studio';
const CREDENTIALS_PATH = path.resolve(__dirname, '../../../scripts/demo/.demo-credentials.local.json');

const TEAM_MEMBERS = [
  { key: 'owner', role: 'Owner', name: 'Ananya Deshmukh', email: 'owner@northwind-demo.example.com', bg: '#DBEAFE', skin: '#F1C29B', hair: '#1E293B', shirt: '#2563EB', glasses: true, style: 'bob' },
  { key: 'admin', role: 'Admin', name: 'Rohan Kulkarni', email: 'admin@northwind-demo.example.com', bg: '#E0E7FF', skin: '#E0A882', hair: '#0F172A', shirt: '#4F46E5', glasses: false, style: 'short' },
  { key: 'pm1', role: 'Project Manager', name: 'Meera Nair', email: 'pm.eng@northwind-demo.example.com', bg: '#CFFAFE', skin: '#D99B72', hair: '#27272A', shirt: '#0891B2', glasses: true, style: 'bun' },
  { key: 'pm2', role: 'Project Manager', name: 'Vikram Sethi', email: 'pm.client@northwind-demo.example.com', bg: '#D1FAE5', skin: '#E5B28A', hair: '#334155', shirt: '#059669', glasses: false, style: 'parted' },
  { key: 'lead1', role: 'Team Lead', name: 'Arjun Verma', email: 'lead.platform@northwind-demo.example.com', bg: '#FEF3C7', skin: '#C98A63', hair: '#18181B', shirt: '#D97706', glasses: false, style: 'short' },
  { key: 'lead2', role: 'Team Lead', name: 'Priya Iyer', email: 'lead.mobile@northwind-demo.example.com', bg: '#FCE7F3', skin: '#E8B894', hair: '#1E1B4B', shirt: '#DB2777', glasses: true, style: 'long' },
  { key: 'dev1', role: 'Team Member', name: 'Kabir Malhotra', email: 'dev.kabir@northwind-demo.example.com', bg: '#EDE9FE', skin: '#DCA27B', hair: '#111827', shirt: '#7C3AED', glasses: false, style: 'curly' },
  { key: 'dev2', role: 'Team Member', name: 'Neha Kapoor', email: 'dev.neha@northwind-demo.example.com', bg: '#E0F2FE', skin: '#F3C8A6', hair: '#312E81', shirt: '#0284C7', glasses: false, style: 'bob' },
  { key: 'qa1', role: 'Team Member', name: 'Siddharth Rao', email: 'qa.sid@northwind-demo.example.com', bg: '#DCFCE7', skin: '#CF916B', hair: '#1F2937', shirt: '#16A34A', glasses: true, style: 'parted' },
  { key: 'viewer', role: 'Viewer', name: 'Divya Menon', email: 'viewer.ops@northwind-demo.example.com', bg: '#F1F5F9', skin: '#E4B18B', hair: '#0F172A', shirt: '#475569', glasses: false, style: 'bun' },
  { key: 'auditor', role: 'Auditor', name: 'Tarun Joshi', email: 'auditor@northwind-demo.example.com', bg: '#FEF9C3', skin: '#D4956E', hair: '#374151', shirt: '#B45309', glasses: true, style: 'short' },
  { key: 'guest', role: 'Guest', name: 'Elena Vance', email: 'guest.client@northwind-demo.example.com', bg: '#FFE4E6', skin: '#F7D5BA', hair: '#78350F', shirt: '#E11D48', glasses: false, style: 'long' },
  { key: 'custom', role: 'Client Reviewer', name: 'Ritu Sharma', email: 'reviewer@northwind-demo.example.com', bg: '#E0E7FF', skin: '#E7B58F', hair: '#1E293B', shirt: '#4338CA', glasses: false, style: 'bob', isCustomRole: true }
];

function buildAvatarSvg(m) {
  const hairPaths = {
    bob: `<path d="M72 104c0-34 24-56 56-56s56 22 56 56v24c0 8-6 14-12 14h-6v-26c0-20-16-34-38-34s-38 14-38 34v26h-6c-6 0-12-6-12-14v-24z" fill="${m.hair}"/>`,
    short: `<path d="M76 104c0-32 22-54 52-54s52 22 52 54v8c-8-14-24-22-52-22s-44 8-52 22v-8z" fill="${m.hair}"/>`,
    bun: `<circle cx="128" cy="46" r="20" fill="${m.hair}"/><path d="M76 106c0-32 22-52 52-52s52 20 52 52v10c-10-16-24-24-52-24s-42 8-52 24v-10z" fill="${m.hair}"/>`,
    parted: `<path d="M75 106c0-33 23-55 53-55s53 22 53 55v6c-12-16-30-22-53-22-18 0-36 7-53 20v-4z" fill="${m.hair}"/>`,
    long: `<path d="M70 106c0-36 25-58 58-58s58 22 58 58v54c0 6-6 10-14 10h-8v-54c0-20-14-32-36-32s-36 12-36 32v54h-8c-8 0-14-4-14-10v-54z" fill="${m.hair}"/>`,
    curly: `<circle cx="96" cy="70" r="22" fill="${m.hair}"/><circle cx="128" cy="60" r="26" fill="${m.hair}"/><circle cx="160" cy="70" r="22" fill="${m.hair}"/><path d="M78 106c0-28 22-46 50-46s50 18 50 46" fill="${m.hair}"/>`
  };
  const glassesSvg = m.glasses
    ? `<rect x="96" y="108" width="24" height="16" rx="5" fill="none" stroke="#1E293B" stroke-width="3"/><rect x="136" y="108" width="24" height="16" rx="5" fill="none" stroke="#1E293B" stroke-width="3"/><line x1="120" y1="115" x2="136" y2="115" stroke="#1E293B" stroke-width="3"/>`
    : '';
  return `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
    <rect width="256" height="256" rx="128" fill="${m.bg}"/>
    <circle cx="128" cy="240" r="82" fill="${m.shirt}"/>
    <rect x="114" y="152" width="28" height="30" rx="12" fill="${m.skin}"/>
    <circle cx="128" cy="116" r="46" fill="${m.skin}"/>
    ${hairPaths[m.style] || hairPaths.short}
    <circle cx="110" cy="116" r="4.2" fill="#0F172A"/>
    <circle cx="146" cy="116" r="4.2" fill="#0F172A"/>
    <path d="M116 135c4 6 20 6 24 0" fill="none" stroke="#7C2D12" stroke-width="3.2" stroke-linecap="round"/>
    ${glassesSvg}
  </svg>`;
}

async function renderAvatarsAndMockupsToPng() {
  let chromium;
  try {
    ({ chromium } = require('../../../client/node_modules/playwright'));
  } catch {
    return null;
  }
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ viewport: { width: 256, height: 256 } });
  const avatarBuffers = {};
  for (const m of TEAM_MEMBERS) {
    const svg = buildAvatarSvg(m);
    await page.setContent(`<html><body style="margin:0;padding:0;background:transparent;">${svg}</body></html>`);
    avatarBuffers[m.key] = await page.screenshot({ type: 'png', omitBackground: true });
  }

  // Also render a clean UI wireframe PNG attachment
  await page.setViewportSize({ width: 800, height: 500 });
  await page.setContent(`
    <html><body style="margin:0;font-family:system-ui,sans-serif;background:#F8FAFC;padding:28px;">
      <div style="background:#fff;border:1px solid #E2E8F0;border-radius:16px;padding:24px;">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;">
          <div style="font-weight:700;font-size:18px;color:#0F172A;">Northwind Gateway v2 — Architecture Spec</div>
          <span style="background:#EFF6FF;color:#1D4ED8;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:600;">Approved Spec</span>
        </div>
        <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:14px;">
          <div style="background:#EFF6FF;border:1px solid #BFDBFE;border-radius:12px;padding:16px;">
            <div style="font-size:12px;font-weight:700;color:#1E40AF;">INGRESS</div>
            <div style="font-size:14px;color:#0F172A;margin-top:6px;">TLS 1.3 + Rate Limiter</div>
          </div>
          <div style="background:#EEF2FF;border:1px solid #C7D2FE;border-radius:12px;padding:16px;">
            <div style="font-size:12px;font-weight:700;color:#3730A3;">TENANT ROUTER</div>
            <div style="font-size:14px;color:#0F172A;margin-top:6px;">Isolated DB Pool</div>
          </div>
          <div style="background:#ECFEFF;border:1px solid #A5F3FC;border-radius:12px;padding:16px;">
            <div style="font-size:12px;font-weight:700;color:#155E75;">AUDIT LEDGER</div>
            <div style="font-size:14px;color:#0F172A;margin-top:6px;">HMAC-SHA256 Chain</div>
          </div>
        </div>
      </div>
    </body></html>
  `);
  const mockupPng = await page.screenshot({ type: 'png' });
  await browser.close();
  return { avatarBuffers, mockupPng };
}

function generateStrongPassword() {
  return crypto.randomBytes(16).toString('base64url') + '!Aa1';
}

function daysAgo(n, hour = 10) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - n);
  d.setUTCHours(hour, 15, 0, 0);
  return d;
}

function dateStrDaysAgo(n) {
  const d = new Date();
  d.setDate(d.getDate() - n);
  return d.toISOString().slice(0, 10);
}

function buildMinimalPdfBuffer(title) {
  const text = `%PDF-1.4\n1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>endobj\n4 0 obj<< /Length 44 >>stream\nBT /F1 12 Tf 72 720 Td (${title}) Tj ET\nendstream\nendobj\nxref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \n0000000190 00000 n \ntrailer<< /Size 5 /Root 1 0 R >>\nstartxref\n284\n%%EOF`;
  return Buffer.from(text, 'utf8');
}

async function seedDemoTenant({ reset = false } = {}) {
  assertSafeLocalEnvironment();

  const host = process.env.MYSQL_HOST || '127.0.0.1';
  const port = Number(process.env.MYSQL_PORT || 3306);
  const user = process.env.MYSQL_USER || 'root';
  const password = process.env.MYSQL_PASSWORD || '';
  const masterDbName = process.env.MYSQL_MASTER_DATABASE || 'pm_master';

  const rootConn = await mysql.createConnection({ host, port, user, password });

  try {
    // Ensure master DB exists & is migrated
    await rootConn.query(`CREATE DATABASE IF NOT EXISTS \`${masterDbName}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
    await migrateMaster();

    // Check idempotency
    const [existingTenants] = await rootConn.query(
      `SELECT id, db_name FROM \`${masterDbName}\`.tenants WHERE slug = ?`,
      [DEMO_SLUG]
    );
    const [dbExists] = await rootConn.query('SHOW DATABASES LIKE ?', [DEMO_TENANT_DB]);

    if (!reset && existingTenants.length > 0 && dbExists.length > 0) {
      const tConn = await mysql.createConnection({ host, port, user, password, database: DEMO_TENANT_DB });
      try {
        const [[uCount]] = await tConn.query('SELECT COUNT(*) AS cnt FROM users');
        const [[bCount]] = await tConn.query('SELECT COUNT(*) AS cnt FROM boards');
        const [[cCount]] = await tConn.query('SELECT COUNT(*) AS cnt FROM cards');
        if (uCount.cnt >= TEAM_MEMBERS.length && bCount.cnt >= 7 && cCount.cnt >= 70 && fs.existsSync(CREDENTIALS_PATH)) {
          console.log(`✓ Demo tenant "${DEMO_COMPANY_NAME}" (${DEMO_TENANT_DB}) already seeded (users=${uCount.cnt}, boards=${bCount.cnt}, cards=${cCount.cnt}). Skipping.`);
          return { skipped: true, tenantId: existingTenants[0].id };
        }
      } finally {
        await tConn.end();
      }
    }

    // Clean only northwind before fresh seed
    if (dbExists.length > 0) {
      await rootConn.query(`DROP DATABASE IF EXISTS \`${DEMO_TENANT_DB}\``);
    }
    for (const t of existingTenants) {
      await rootConn.execute(`DELETE FROM \`${masterDbName}\`.tenant_user_directory WHERE tenant_id = ?`, [t.id]);
      await rootConn.execute(`DELETE FROM \`${masterDbName}\`.tenants WHERE id = ?`, [t.id]);
    }

    await rootConn.query(`CREATE DATABASE \`${DEMO_TENANT_DB}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
    await migrateSingleTenant(DEMO_TENANT_DB);

    const masterConn = await mysql.createConnection({ host, port, user, password, database: masterDbName });
    const tenantConn = await mysql.createConnection({ host, port, user, password, database: DEMO_TENANT_DB });

    try {
      const tenantUuid = crypto.randomUUID();
      const [tRes] = await masterConn.execute(
        `INSERT INTO tenants (uuid, slug, name, db_name, status, plan, owner_email, created_at)
         VALUES (?, ?, ?, ?, 'active', 'enterprise', ?, DATE_SUB(NOW(), INTERVAL 70 DAY))`,
        [tenantUuid, DEMO_SLUG, DEMO_COMPANY_NAME, DEMO_TENANT_DB, TEAM_MEMBERS[0].email]
      );
      const tenantId = tRes.insertId;

      const tenantDbWrapper = {
        query: (sql, params) => tenantConn.query(sql, params).then(([rows]) => rows),
        execute: (sql, params) => tenantConn.execute(sql, params)
      };
      await syncPermissionCatalog(tenantDbWrapper);

      // Render avatars & mockup PNG
      const rendered = await renderAvatarsAndMockupsToPng();

      // Generate credentials and create users
      const credentials = {
        tenant: { id: tenantId, slug: DEMO_SLUG, name: DEMO_COMPANY_NAME, db: DEMO_TENANT_DB },
        users: {}
      };
      const userMap = new Map();

      for (let i = 0; i < TEAM_MEMBERS.length; i++) {
        const m = TEAM_MEMBERS[i];
        const plainPassword = generateStrongPassword();
        const passwordHash = await bcrypt.hash(plainPassword, 10);

        const [uRes] = await tenantConn.execute(
          `INSERT INTO users (name, email, password_hash, must_change_password, failed_login_attempts, timezone, locale, created_at)
           VALUES (?, ?, ?, 0, 0, 'Asia/Kolkata', 'en-IN', DATE_SUB(NOW(), INTERVAL ? DAY))`,
          [m.name, m.email, passwordHash, 68 - i * 2]
        );
        const userId = uRes.insertId;

        let avatarUrl = null;
        if (rendered && rendered.avatarBuffers[m.key]) {
          const saved = await storage.saveAvatar(tenantId, userId, {
            buffer: rendered.avatarBuffers[m.key],
            mimetype: 'image/png',
            originalname: `${m.key}-avatar.png`
          });
          avatarUrl = saved.file_url;
          await tenantConn.execute('UPDATE users SET avatar_url = ? WHERE id = ?', [avatarUrl, userId]);
        }

        await masterConn.execute(
          'INSERT INTO tenant_user_directory (tenant_id, email, created_at) VALUES (?, ?, NOW())',
          [tenantId, m.email]
        );

        userMap.set(m.key, { id: userId, ...m, avatarUrl });
        credentials.users[m.key] = { email: m.email, password: plainPassword, role: m.role, name: m.name };
      }

      fs.mkdirSync(path.dirname(CREDENTIALS_PATH), { recursive: true });
      fs.writeFileSync(CREDENTIALS_PATH, JSON.stringify(credentials, null, 2), 'utf8');

      // System roles map
      const [sysRoles] = await tenantConn.query('SELECT id, name, rank FROM roles WHERE workspace_id IS NULL');
      const roleMap = new Map(sysRoles.map((r) => [r.name, r]));

      // Create 3 Workspaces
      const baseSettings = {
        timezone: 'Asia/Kolkata',
        working_days: [1, 2, 3, 4, 5],
        cutoff_time: '18:00',
        holidays: ['2026-01-26', '2026-08-15']
      };

      const workspaceDefs = [
        {
          key: 'eng',
          name: 'Product Engineering',
          description: 'Core platform architecture, API services, and mobile client releases.',
          settings: { ...baseSettings, icon: 'cpu', color: '#2563EB' },
          members: ['owner', 'admin', 'pm1', 'lead1', 'lead2', 'dev1', 'dev2', 'qa1', 'viewer', 'auditor']
        },
        {
          key: 'client',
          name: 'Client Delivery',
          description: 'Customer onboarding sprints, rollout milestones, and external stakeholder reviews.',
          settings: { ...baseSettings, icon: 'briefcase', color: '#4F46E5' },
          members: ['owner', 'admin', 'pm2', 'lead1', 'dev1', 'qa1', 'guest', 'custom']
        },
        {
          key: 'ops',
          name: 'Operations and PMO',
          description: 'Quarterly governance reviews, security audits, and facilities coordination.',
          settings: { ...baseSettings, icon: 'shield', color: '#0E7490' },
          members: ['owner', 'admin', 'pm1', 'pm2', 'viewer', 'auditor']
        }
      ];

      const wsIds = {};
      for (const w of workspaceDefs) {
        const [wRes] = await tenantConn.execute(
          `INSERT INTO workspaces (name, description, settings, is_archived, created_at)
           VALUES (?, ?, ?, 0, DATE_SUB(NOW(), INTERVAL 68 DAY))`,
          [w.name, w.description, JSON.stringify(w.settings)]
        );
        wsIds[w.key] = wRes.insertId;
      }

      // Create Custom Role "Client Reviewer" in Client Delivery workspace
      const [customRoleRes] = await tenantConn.execute(
        `INSERT INTO roles (workspace_id, name, is_system, is_editable, rank, created_by_user_id, created_at)
         VALUES (?, 'Client Reviewer', 0, 1, 25, ?, NOW())`,
        [wsIds.client, userMap.get('owner').id]
      );
      const customRoleId = customRoleRes.insertId;
      const customPermKeys = ['workspace.view', 'project.view', 'task.view', 'comment.view', 'comment.create', 'attachment.view', 'label.view'];
      const [permRows] = await tenantConn.query('SELECT id, `key` FROM permissions WHERE `key` IN (?)', [customPermKeys]);
      for (const pr of permRows) {
        await tenantConn.execute(
          'INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?)',
          [customRoleId, pr.id]
        );
      }

      // Assign workspace members
      for (const w of workspaceDefs) {
        const wsId = wsIds[w.key];
        for (const mKey of w.members) {
          const u = userMap.get(mKey);
          const rId = u.isCustomRole ? customRoleId : roleMap.get(u.role).id;
          await tenantConn.execute(
            `INSERT INTO workspace_members (workspace_id, user_id, role_id, role, status)
             VALUES (?, ?, ?, ?, 'active')`,
            [wsId, u.id, rId, u.role]
          );
        }
      }

      // Create 7 Boards
      const boardDefs = [
        { key: 'web', ws: 'eng', name: 'Website Revamp', bg: 'board-mist-blue', daysAgo: 62 },
        { key: 'api', ws: 'eng', name: 'API Migration', bg: 'board-lavender', daysAgo: 56 },
        { key: 'mobile', ws: 'eng', name: 'Mobile App Release', bg: 'board-sky', daysAgo: 48 },
        { key: 'onboard', ws: 'client', name: 'Client Onboarding', bg: 'board-mint', daysAgo: 42 },
        { key: 'portal', ws: 'client', name: 'Enterprise Portal Rollout', bg: 'board-sage', daysAgo: 35 },
        { key: 'compliance', ws: 'ops', name: 'Quarterly Compliance Review', bg: 'board-sand', daysAgo: 30 },
        { key: 'office', ws: 'ops', name: 'Office Move', bg: 'board-peach', daysAgo: 24 }
      ];

      const listNames = [
        { name: 'Backlog', isDone: 0 },
        { name: 'To Do', isDone: 0 },
        { name: 'In Progress', isDone: 0 },
        { name: 'In Review', isDone: 0 },
        { name: 'Blocked', isDone: 0 },
        { name: 'Done', isDone: 1 }
      ];

      const labelPalette = [
        { name: 'Platform', color: 'blue' },
        { name: 'Security', color: 'purple' },
        { name: 'Urgent', color: 'rose' },
        { name: 'Release', color: 'green' },
        { name: 'Client', color: 'teal' },
        { name: 'Infra', color: 'amber' }
      ];

      const cardTemplates = [
        ['Finalize zero-downtime database cutover plan', 'Document rollback checkpoints, connection pool drain windows, and read-replica verification steps.', 2],
        ['Audit OAuth token rotation and session expiry', 'Verify refresh token rotation intervals and revoke stale device sessions on password change.', 5],
        ['Build responsive Kanban column keyboard navigation', 'Ensure arrow keys and Tab focus rings meet WCAG 2.1 AA contrast across light surfaces.', 3],
        ['Configure automated daily backup verification', 'Run weekly restore dry-runs on staging snapshots and log checksums to the PMO ledger.', 5],
        ['Prepare customer kickoff deck and milestone schedule', 'Align engineering, QA, and client stakeholders on UAT sign-off criteria.', 1],
        ['Resolve ingress rate-limiter burst threshold', 'Investigate 429 spikes during bulk CSV import and tune token-bucket burst capacity.', 4],
        ['Implement structured attachment preview modal', 'Support PDF, PNG, and spreadsheet previews with tenant-scoped signed URLs.', 2],
        ['Standardize error boundary telemetry payloads', 'Strip PII and session identifiers from client error reports before logging.', 5],
        ['Upgrade WebSocket presence heartbeats', 'Reduce stale presence indicators when mobile browsers suspend background tabs.', 1],
        ['Draft Q3 compliance evidence matrix', 'Map role permission changes and 2FA enforcement logs to quarterly governance checklist.', 3],
        ['Design onboarding checklist for new field engineers', 'Include workspace tour, Daily Tracker cadence, and security policy acknowledgment.', 0],
        ['Optimize board query with composite index', 'Benchmark 500-card board load latency under concurrent tenant traffic.', 5]
      ];

      const boardIds = {};
      const allCardsForTracker = [];
      const ownerId = userMap.get('owner').id;
      const dev1Id = userMap.get('dev1').id;
      const dev2Id = userMap.get('dev2').id;
      const lead1Id = userMap.get('lead1').id;
      const pm1Id = userMap.get('pm1').id;

      for (let bIdx = 0; bIdx < boardDefs.length; bIdx++) {
        const b = boardDefs[bIdx];
        const wsId = wsIds[b.ws];
        const [bRes] = await tenantConn.execute(
          `INSERT INTO boards (workspace_id, name, background_color, is_archived, created_at)
           VALUES (?, ?, ?, 0, DATE_SUB(NOW(), INTERVAL ? DAY))`,
          [wsId, b.name, b.bg, b.daysAgo]
        );
        const boardId = bRes.insertId;
        boardIds[b.key] = boardId;

        // Board members (include guest on Client Onboarding board only)
        const wsDef = workspaceDefs.find((w) => w.key === b.ws);
        for (const mKey of wsDef.members) {
          if (mKey === 'guest' && b.key !== 'onboard') continue;
          const u = userMap.get(mKey);
          await tenantConn.execute(
            'INSERT INTO board_members (board_id, user_id) VALUES (?, ?)',
            [boardId, u.id]
          );
        }

        // Lists
        const listIds = [];
        for (let lIdx = 0; lIdx < listNames.length; lIdx++) {
          const l = listNames[lIdx];
          const [lRes] = await tenantConn.execute(
            `INSERT INTO lists (board_id, name, position, is_archived, is_done_list, created_at)
             VALUES (?, ?, ?, 0, ?, DATE_SUB(NOW(), INTERVAL ? DAY))`,
            [boardId, l.name, (lIdx + 1) * 1000, l.isDone, b.daysAgo]
          );
          listIds.push(lRes.insertId);
        }

        // Labels
        const labelIds = [];
        for (const lbl of labelPalette) {
          const [lblRes] = await tenantConn.execute(
            'INSERT INTO labels (board_id, name, color, created_by_user_id, is_custom) VALUES (?, ?, ?, ?, 1)',
            [boardId, lbl.name, lbl.color, ownerId]
          );
          labelIds.push(lblRes.insertId);
        }

        // 12 cards per board (84 total) spread over 8-10 weeks
        for (let cIdx = 0; cIdx < cardTemplates.length; cIdx++) {
          const [baseTitle, desc, defaultListIdx] = cardTemplates[cIdx];
          const listIdx = (cIdx + bIdx) % 6;
          const isDone = listIdx === 5;
          const isArchived = cIdx === 11 && bIdx % 2 === 1;
          const createdDaysAgo = Math.max(2, b.daysAgo - cIdx * 4);
          const dueOffset = listIdx === 4 ? -2 : (cIdx % 5) - 1; // mix of overdue, today, this week, later
          const dueDate = dateStrDaysAgo(-dueOffset);
          const startDate = dateStrDaysAgo(Math.min(createdDaysAgo, 7));

          const [cRes] = await tenantConn.execute(
            `INSERT INTO cards (
              list_id, created_by, title, description, position, due_date, start_date,
              todo_at, in_progress_at, review_at, is_complete, completed_at, completed_by,
              completion_note, is_archived, created_at, first_moved_or_assigned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              listIds[listIdx],
              pm1Id,
              `${b.name.split(' ')[0]}: ${baseTitle}`,
              `${desc}\n\n- Verified acceptance criteria\n- Linked to ${b.name} milestone`,
              (cIdx + 1) * 1000,
              dueDate,
              startDate,
              daysAgo(Math.max(1, createdDaysAgo - 1)),
              listIdx >= 2 ? daysAgo(Math.max(1, createdDaysAgo - 2)) : null,
              listIdx >= 3 ? daysAgo(Math.max(0, createdDaysAgo - 3)) : null,
              isDone ? 1 : 0,
              isDone ? daysAgo(Math.max(0, (bIdx + cIdx) % 14)) : null,
              isDone ? lead1Id : null,
              isDone ? 'Verified in staging and signed off by QA.' : null,
              isArchived ? 1 : 0,
              daysAgo(createdDaysAgo),
              daysAgo(Math.max(1, createdDaysAgo - 1))
            ]
          );
          const cardId = cRes.insertId;

          // Assign members (Owner + Team Member + Lead mix; never assign Viewer)
          const assigneeKeys =
            cIdx % 4 === 0 ? ['owner', 'dev1'] :
            cIdx % 4 === 1 ? ['dev1', 'lead1'] :
            cIdx % 4 === 2 ? ['dev2', 'pm1'] : ['owner', 'lead2'];
          for (const aKey of assigneeKeys) {
            const aUser = userMap.get(aKey);
            await tenantConn.execute(
              'INSERT INTO card_members (card_id, user_id, assigned_by_user_id) VALUES (?, ?, ?)',
              [cardId, aUser.id, pm1Id]
            );
          }

          if (!isDone && !isArchived && b.ws === 'eng') {
            allCardsForTracker.push({ cardId, title: `${b.name.split(' ')[0]}: ${baseTitle}`, assigneeKeys });
          }

          // Label
          await tenantConn.execute(
            'INSERT INTO card_labels (card_id, label_id) VALUES (?, ?)',
            [cardId, labelIds[(cIdx + bIdx) % labelIds.length]]
          );

          // Checklist on every 2nd card
          if (cIdx % 2 === 0) {
            const [clRes] = await tenantConn.execute(
              'INSERT INTO checklists (card_id, title, position) VALUES (?, ?, 1000)',
              [cardId, 'Delivery Readiness']
            );
            const clId = clRes.insertId;
            const items = ['Confirm specification sign-off', 'Run automated regression checks', 'Update release changelog'];
            for (let k = 0; k < items.length; k++) {
              const checked = isDone || k === 0 ? 1 : 0;
              await tenantConn.execute(
                `INSERT INTO checklist_items (checklist_id, text, is_checked, position, created_by, ticked_by, ticked_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [clId, items[k], checked, (k + 1) * 1000, pm1Id, checked ? lead1Id : null, checked ? new Date() : null]
              );
            }
          }

          // Threaded comments with @mentions on every 3rd card
          if (cIdx % 3 === 0) {
            const [cm1] = await tenantConn.execute(
              `INSERT INTO comments (card_id, user_id, body, created_at)
               VALUES (?, ?, ?, DATE_SUB(NOW(), INTERVAL 2 DAY))`,
              [cardId, lead1Id, `@${TEAM_MEMBERS[0].name} ready for final review before Friday cutoff.`]
            );
            await tenantConn.execute(
              `INSERT INTO comments (card_id, user_id, parent_comment_id, root_comment_id, body, created_at)
               VALUES (?, ?, ?, ?, ?, DATE_SUB(NOW(), INTERVAL 1 DAY))`,
              [cardId, ownerId, cm1.insertId, cm1.insertId, 'Looks solid — verified the checklist and staging metrics.']
            );
          }

          // Attachments on first two cards of Board 1 & Board 2
          if (bIdx < 2 && cIdx < 2 && rendered) {
            const isPdf = cIdx === 1;
            const fileBuf = isPdf ? buildMinimalPdfBuffer('Northwind Architecture Spec') : rendered.mockupPng;
            const fileName = isPdf ? 'northwind-architecture-spec.pdf' : 'gateway-architecture-preview.png';
            const mime = isPdf ? 'application/pdf' : 'image/png';
            const savedAtt = await storage.save({
              buffer: fileBuf,
              mimetype: mime,
              originalname: fileName,
              size: fileBuf.length
            }, cardId, tenantId);
            await tenantConn.execute(
              `INSERT INTO attachments (card_id, uploaded_by_user_id, file_name, file_url, file_type, file_size_bytes, created_at)
               VALUES (?, ?, ?, ?, ?, ?, NOW())`,
              [cardId, lead1Id, fileName, savedAtt.file_url, mime, fileBuf.length]
            );
          }
        }
      }

      // Daily Tracker: 9 working days of history + today showing ALL 5 states in Product Engineering
      const engWsId = wsIds.eng;
      const workingDaysBack = [11, 10, 9, 8, 7, 4, 3, 2, 1, 0];
      const trackerMembers = ['owner', 'pm1', 'lead1', 'lead2', 'dev1', 'dev2', 'qa1'];

      for (const dBack of workingDaysBack) {
        const workDate = dateStrDaysAgo(dBack);
        const isToday = dBack === 0;

        for (const mKey of trackerMembers) {
          const u = userMap.get(mKey);
          // Today's 5-state showcase:
          // - qa1 (Siddharth Rao): ON_LEAVE
          // - dev2 (Neha Kapoor): NOT_UPDATED (skip inserting today's daily_update)
          // - dev1 (Kabir Malhotra): BLOCKED
          // - viewer (Divya Menon): NO_TASKS (has 0 assigned cards)
          // - owner, pm1, lead1, lead2: ON_TRACK
          if (isToday && mKey === 'qa1') {
            await tenantConn.execute(
              `INSERT INTO leave_days (user_id, date, reason, approved_by, status, requested_by, approved_at, created_at)
               VALUES (?, ?, 'Scheduled annual leave', ?, 'approved', ?, NOW(), NOW())`,
              [u.id, workDate, ownerId, u.id]
            );
            continue;
          }
          if (isToday && mKey === 'dev2') {
            continue; // Not updated yet today
          }

          const status = isToday && mKey === 'dev1' ? 'blocked' : (dBack % 4 === 0 && mKey === 'lead2' ? 'done' : 'working');
          const summaryNote =
            status === 'blocked'
              ? 'Blocked on upstream ingress rate-limiter burst config; awaiting infra sign-off.'
              : status === 'done'
              ? 'Completed mobile release smoke suite and published staging build.'
              : 'Progressing on scheduled sprint deliverables; integration tests passing.';

          const [duRes] = await tenantConn.execute(
            `INSERT INTO daily_updates (workspace_id, user_id, work_date, status, summary_note, original_text_hash, version, created_at)
             VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
            [
              engWsId,
              u.id,
              workDate,
              status,
              summaryNote,
              crypto.createHash('sha256').update(summaryNote).digest('hex'),
              daysAgo(dBack, 11)
            ]
          );
          const duId = duRes.insertId;
          const memberCard = allCardsForTracker.find((c) => c.assigneeKeys.includes(mKey));
          if (memberCard) {
            await tenantConn.execute(
              `INSERT INTO daily_update_items (daily_update_id, card_id, status, note, created_at)
               VALUES (?, ?, ?, ?, ?)`,
              [duId, memberCard.cardId, status, summaryNote, daysAgo(dBack, 11)]
            );
          }
        }
      }

      // Notes: 6 pastel sticky notes for Owner (1 pinned)
      const stickyNotes = [
        { content: 'Q3 Security Sign-off\nVerify 2FA enrollment across all Client Delivery leads before Friday.', color: 'sky', x: 120, y: 110, w: 260, h: 210, pinned: 1 },
        { content: 'API Migration Cutover\nConfirm read-replica lag < 50ms prior to DNS switch.', color: 'yellow', x: 420, y: 140, w: 240, h: 190, pinned: 0 },
        { content: 'Client Onboarding\nShare updated milestone calendar with Elena & Ritu.', color: 'mint', x: 700, y: 120, w: 250, h: 200, pinned: 0 },
        { content: 'Daily Tracker Review\nFollow up with Kabir on ingress rate-limiter ticket.', color: 'peach', x: 160, y: 360, w: 245, h: 195, pinned: 0 },
        { content: 'Compliance Archive\nExport monthly HMAC-verified audit log snapshot.', color: 'lilac', x: 450, y: 370, w: 240, h: 185, pinned: 0 },
        { content: 'Office Move Logistics\nConfirm badge access sync with IT operations.', color: 'sage', x: 730, y: 355, w: 235, h: 185, pinned: 0 }
      ];
      for (let idx = 0; idx < stickyNotes.length; idx++) {
        const n = stickyNotes[idx];
        await tenantConn.execute(
          `INSERT INTO user_notes (user_id, content, color, x, y, width, height, z_index, is_pinned, rotation_seed, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())`,
          [ownerId, n.content, n.color, n.x, n.y, n.w, n.h, idx + 1, n.pinned, (idx % 3) - 1]
        );
      }

      // Audit events & notifications
      const auditSamples = [
        { action: 'role.created', category: 'role', entityType: 'role', label: 'Client Reviewer', actor: ownerId, actorName: TEAM_MEMBERS[0].name, actorRole: 'Owner' },
        { action: 'member.role_updated', category: 'member', entityType: 'member', label: 'Ritu Sharma → Client Reviewer', actor: ownerId, actorName: TEAM_MEMBERS[0].name, actorRole: 'Owner' },
        { action: 'card.moved', category: 'card', entityType: 'card', label: 'Website: Finalize zero-downtime cutover', actor: lead1Id, actorName: TEAM_MEMBERS[4].name, actorRole: 'Team Lead' },
        { action: 'checkin.submitted', category: 'checkin', entityType: 'daily_update', label: 'Blocked on ingress rate-limiter', actor: dev1Id, actorName: TEAM_MEMBERS[6].name, actorRole: 'Team Member' },
        { action: 'workspace.settings_updated', category: 'workspace', entityType: 'workspace', label: 'Product Engineering (Asia/Kolkata)', actor: ownerId, actorName: TEAM_MEMBERS[0].name, actorRole: 'Owner' }
      ];
      for (let i = 0; i < auditSamples.length; i++) {
        const a = auditSamples[i];
        await tenantConn.execute(
          `INSERT INTO audit_events (
            event_uid, occurred_at, workspace_id, actor_user_id, actor_type, actor_name, actor_role,
            action, category, entity_type, entity_label, outcome, severity, source
          ) VALUES (?, DATE_SUB(NOW(), INTERVAL ? HOUR), ?, ?, 'user', ?, ?, ?, ?, ?, ?, 'success', 'info', 'api')`,
          [crypto.randomUUID(), i * 3 + 1, engWsId, a.actor, a.actorName, a.actorRole, a.action, a.category, a.entityType, a.label]
        );
      }

      const notifSamples = [
        { type: 'mention', eventType: 'comment.mentioned', msg: 'Arjun Verma mentioned you on Website: Finalize zero-downtime cutover plan', actor: lead1Id, read: 0 },
        { type: 'blocker', eventType: 'daily_tracker.blocked', msg: 'Kabir Malhotra reported a blocker in Product Engineering Daily Tracker', actor: dev1Id, read: 0 },
        { type: 'card_completed', eventType: 'card.completed', msg: 'Priya Iyer completed Mobile: Standardize error boundary telemetry', actor: userMap.get('lead2').id, read: 1 }
      ];
      for (const nf of notifSamples) {
        await tenantConn.execute(
          `INSERT INTO notifications (user_id, type, event_type, workspace_id, actor_user_id, message, is_read, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, NOW())`,
          [ownerId, nf.type, nf.eventType, engWsId, nf.actor, nf.msg, nf.read]
        );
      }

      console.log(`✓ Seeded "${DEMO_COMPANY_NAME}" (${DEMO_TENANT_DB}, id=${tenantId})`);
      console.log(`  • Members: ${TEAM_MEMBERS.length} (including 8 system roles + Client Reviewer custom role)`);
      console.log(`  • Workspaces: ${workspaceDefs.length} | Boards: ${boardDefs.length} | Cards: ${boardDefs.length * cardTemplates.length}`);
      console.log(`  • Daily Tracker: ${workingDaysBack.length} days (all 5 states represented today) | Notes: ${stickyNotes.length}`);
      console.log(`  • Credentials stored in gitignored file: ${CREDENTIALS_PATH}`);

      return { skipped: false, tenantId };
    } finally {
      await masterConn.end();
      await tenantConn.end();
    }
  } finally {
    await rootConn.end();
  }
}

if (require.main === module) {
  const reset = process.argv.includes('--reset');
  seedDemoTenant({ reset })
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err.message || err);
      process.exit(1);
    });
}

module.exports = { seedDemoTenant, TEAM_MEMBERS, DEMO_COMPANY_NAME };
