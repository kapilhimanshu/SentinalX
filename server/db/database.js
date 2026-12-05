import fs from 'node:fs';
import path from 'node:path';
import initSqlJs from 'sql.js';
import { config } from '../config.js';
import { applySchema } from './schema.js';
import { seedInitialData } from './seed.js';

class DatabaseWrapper {
  constructor(sqlDb, filePath) {
    this.sqlDb = sqlDb;
    this.filePath = filePath;
    this.isMemory = filePath === ':memory:';
  }

  save() {
    if (this.isMemory) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const data = this.sqlDb.export();
    const tmpPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tmpPath, Buffer.from(data));
    fs.renameSync(tmpPath, this.filePath);
  }

  exec(sql) {
    this.sqlDb.run(sql);
    this.save();
  }

  run(sql, params = []) {
    const stmt = this.sqlDb.prepare(sql);
    try {
      stmt.bind(params);
      stmt.step();
    } finally {
      stmt.free();
    }
    this.save();
    return { changes: this.sqlDb.getRowsModified() };
  }

  get(sql, params = []) {
    const stmt = this.sqlDb.prepare(sql);
    try {
      stmt.bind(params);
      if (stmt.step()) {
        return stmt.getAsObject();
      }
      return undefined;
    } finally {
      stmt.free();
    }
  }

  all(sql, params = []) {
    const stmt = this.sqlDb.prepare(sql);
    const rows = [];
    try {
      stmt.bind(params);
      while (stmt.step()) {
        rows.push(stmt.getAsObject());
      }
      return rows;
    } finally {
      stmt.free();
    }
  }
}

let dbInstance = null;

export async function initDatabase(customPath = null) {
  if (dbInstance && !customPath) return dbInstance;

  const targetPath = customPath || config.dbPath;
  const SQL = await initSqlJs();

  let sqlDb;
  if (targetPath !== ':memory:' && fs.existsSync(targetPath)) {
    const fileBuf = fs.readFileSync(targetPath);
    sqlDb = new SQL.Database(fileBuf);
  } else {
    sqlDb = new SQL.Database();
  }

  const wrapper = new DatabaseWrapper(sqlDb, targetPath);
  wrapper.sqlDb.run('PRAGMA foreign_keys = ON;');
  applySchema(wrapper);
  seedInitialData(wrapper);

  dbInstance = wrapper;
  return wrapper;
}

export function getDb() {
  if (!dbInstance) {
    throw new Error('Database not initialized. Call initDatabase() first.');
  }
  return dbInstance;
}
