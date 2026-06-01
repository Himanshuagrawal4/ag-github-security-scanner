const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

function resolveDatabasePath() {
  const configured = process.env.DATABASE_PATH || 'database/ag-security-scanner.sqlite';
  return path.isAbsolute(configured) ? configured : path.join(process.cwd(), configured);
}

function initializeDatabase() {
  const dbPath = resolveDatabasePath();
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });

  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('busy_timeout = 5000');

  const schemaPath = path.join(process.cwd(), 'database', 'schema.sql');
  const schema = fs.readFileSync(schemaPath, 'utf8');
  db.exec(schema);

  return db;
}

module.exports = {
  initializeDatabase,
  resolveDatabasePath
};
