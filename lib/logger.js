const fs = require('fs');
const path = require('path');

const LOG_DIR = path.join(process.cwd(), 'logs');
const APP_LOG = path.join(LOG_DIR, 'app.log');

function ensureLogDir() {
  fs.mkdirSync(path.join(LOG_DIR, 'scans'), { recursive: true });
}

function serialize(level, message, meta = {}) {
  return JSON.stringify({
    timestamp: new Date().toISOString(),
    level,
    message,
    ...meta
  });
}

function write(level, message, meta = {}) {
  ensureLogDir();
  const line = `${serialize(level, message, meta)}\n`;
  fs.appendFileSync(APP_LOG, line);
  const method = level === 'ERROR' ? 'error' : level === 'WARN' ? 'warn' : 'log';
  console[method](`[${level}] ${message}`, Object.keys(meta).length ? meta : '');
}

function writeScan(scanId, level, message, meta = {}) {
  ensureLogDir();
  const line = `${serialize(level, message, meta)}\n`;
  fs.appendFileSync(path.join(LOG_DIR, 'scans', `${scanId}.log`), line);
}

module.exports = {
  debug: (message, meta) => write('DEBUG', message, meta),
  info: (message, meta) => write('INFO', message, meta),
  warn: (message, meta) => write('WARN', message, meta),
  error: (message, meta) => write('ERROR', message, meta),
  scan: writeScan
};
