// server/src/scripts/teardownDemoTenant.js
// Cleanly drops ONLY the Northwind Delivery Studio demo tenant (pm_t_northwind)
// and removes its master directory entries. Enforces strict local-dev host guards.

const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });
const mysql = require('mysql2/promise');

const DEMO_SLUG = 'northwind';
const DEMO_TENANT_DB = 'pm_t_northwind';

function assertSafeLocalEnvironment() {
  if (process.env.NODE_ENV === 'production') {
    throw new Error('[SAFETY ABORT] Refusing to run demo script when NODE_ENV=production.');
  }

  const host = (process.env.MYSQL_HOST || '127.0.0.1').trim().toLowerCase();
  const allowedExtra = (process.env.DEMO_ALLOW_HOST || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  const allowedHosts = new Set(['127.0.0.1', 'localhost', '::1', ...allowedExtra]);

  if (!allowedHosts.has(host)) {
    throw new Error(
      `[SAFETY ABORT] Refusing to run against non-local MYSQL_HOST="${host}". Allowed: localhost, 127.0.0.1, or DEMO_ALLOW_HOST.`
    );
  }

  const urlsToCheck = [
    process.env.CLIENT_URL || '',
    process.env.API_URL || '',
    process.env.VITE_API_URL || '',
    process.env.DOMAIN || ''
  ].join(' ').toLowerCase();

  const forbiddenPatterns = ['solarman.in', 'meridian.solarman.in', 'pmt.solarman.in', 'pmtmgmt.solarman.in'];
  for (const pattern of forbiddenPatterns) {
    if (urlsToCheck.includes(pattern)) {
      throw new Error(
        `[SAFETY ABORT] Refusing to run: environment URL references production domain "${pattern}".`
      );
    }
  }
}

async function teardownDemoTenant() {
  assertSafeLocalEnvironment();

  const host = process.env.MYSQL_HOST || '127.0.0.1';
  const port = Number(process.env.MYSQL_PORT || 3306);
  const user = process.env.MYSQL_USER || 'root';
  const password = process.env.MYSQL_PASSWORD || '';
  const masterDb = process.env.MYSQL_MASTER_DATABASE || 'pm_master';

  const conn = await mysql.createConnection({ host, port, user, password });

  try {
    const [dbs] = await conn.query('SHOW DATABASES LIKE ?', [DEMO_TENANT_DB]);
    if (dbs.length > 0) {
      await conn.query(`DROP DATABASE IF EXISTS \`${DEMO_TENANT_DB}\``);
      console.log(`✓ Dropped database ${DEMO_TENANT_DB}`);
    } else {
      console.log(`• Database ${DEMO_TENANT_DB} does not exist (already clean)`);
    }

    const [masterExists] = await conn.query('SHOW DATABASES LIKE ?', [masterDb]);
    if (masterExists.length > 0) {
      const [tenants] = await conn.query(
        `SELECT id FROM \`${masterDb}\`.tenants WHERE slug = ? OR db_name = ?`,
        [DEMO_SLUG, DEMO_TENANT_DB]
      );
      for (const t of tenants) {
        await conn.execute(
          `DELETE FROM \`${masterDb}\`.tenant_user_directory WHERE tenant_id = ?`,
          [t.id]
        );
        await conn.execute(
          `DELETE FROM \`${masterDb}\`.tenants WHERE id = ?`,
          [t.id]
        );
        console.log(`✓ Removed master tenant record id=${t.id} (${DEMO_SLUG})`);
      }
      if (tenants.length === 0) {
        console.log(`• No master tenant record found for slug="${DEMO_SLUG}"`);
      }
    }
  } finally {
    await conn.end();
  }
}

if (require.main === module) {
  teardownDemoTenant()
    .then(() => {
      console.log('✓ Demo tenant teardown complete.');
      process.exit(0);
    })
    .catch((err) => {
      console.error(err.message || err);
      process.exit(1);
    });
}

module.exports = { teardownDemoTenant, assertSafeLocalEnvironment, DEMO_SLUG, DEMO_TENANT_DB };
