// State store: Postgres if DATABASE_URL is set (survives Render restarts), else a JSON file.
const fs = require('fs');
const path = require('path');

const empty = () => ({ users: [], servers: [] });

async function createStore() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg');
    const pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.PGSSL === 'off' ? false : { rejectUnauthorized: false },
    });
    await pool.query('CREATE TABLE IF NOT EXISTS kv (k text PRIMARY KEY, v jsonb NOT NULL)');
    return {
      kind: 'postgres',
      async load() {
        const r = await pool.query("SELECT v FROM kv WHERE k='state'");
        return r.rows[0] ? r.rows[0].v : empty();
      },
      async save(state) {
        await pool.query(
          "INSERT INTO kv (k, v) VALUES ('state', $1) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v",
          [JSON.stringify(state)]
        );
      },
    };
  }
  const dir = process.env.DATA_DIR || path.join(__dirname, 'data');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'state.json');
  return {
    kind: 'file',
    async load() {
      try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return empty(); }
    },
    async save(state) {
      fs.writeFileSync(file + '.tmp', JSON.stringify(state, null, 2));
      fs.renameSync(file + '.tmp', file);
    },
  };
}
module.exports = { createStore };
