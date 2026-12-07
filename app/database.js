import { DatabaseSync } from 'node:sqlite';
import { schema, migrateV1ToV2 } from './schema.js';
import { sha, requireThat } from '../identity/format.js';

export function openDatabase(path, authority, auditKey, admin, at) {
  const inner = new DatabaseSync(path);
  inner.exec('PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;');
  const {user_version: version} = inner.prepare('PRAGMA user_version').get();
  requireThat(version===0 || version===1 || version===2, 500, 'DATABASE_VERSION');
  if (version===1) {
    // Rebuilding the activations table needs foreign_keys off outside a
    // transaction; the migration itself is atomic.
    try {
      inner.exec('PRAGMA foreign_keys=OFF;');
      migrateV1ToV2(inner);
      inner.exec('PRAGMA foreign_keys=ON;');
    } catch (error) {
      inner.close();
      throw error;
    }
  }
  inner.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; BEGIN IMMEDIATE');
  try {
    if (version===0) {
      inner.exec(schema);
      const put = inner.prepare('INSERT INTO settings VALUES (?,?)');
      put.run('authority',sha(authority));
      put.run('audit',sha(auditKey));
      put.run('lastTime',String(at));
      inner.prepare('INSERT INTO people VALUES (?,?,?,?,?,NULL)').run(admin.id,'admin',admin.publicKey,null,at);
    }
    const get = inner.prepare('SELECT value FROM settings WHERE name=?');
    requireThat(get.get('authority')?.value===sha(authority), 500, 'AUTHORITY_CHANGED');
    requireThat(get.get('audit')?.value===sha(auditKey), 500, 'AUDIT_KEY_CHANGED');
    const actor = inner.prepare('SELECT * FROM people WHERE id=?').get(admin.id);
    requireThat(actor?.role==='admin' && actor.public_key===admin.publicKey && actor.disabled_at===null,
      500, 'ADMIN_CHANGED');
    requireThat(at>=Number(get.get('lastTime')?.value), 503, 'CLOCK_ROLLBACK');
    inner.exec('COMMIT');
  } catch (error) {
    inner.exec('ROLLBACK');
    inner.close();
    throw error;
  }
  let busy = false;
  return {
    get(statement,...params) {
      return inner.prepare(statement).get(...params);
    },
    all(statement,...params) {
      return inner.prepare(statement).all(...params);
    },
    run(statement,...params) {
      requireThat(busy,500,'WRITE_OUTSIDE_TRANSACTION');
      return inner.prepare(statement).run(...params);
    },
    transaction(at, callback) {
      requireThat(!busy,500,'NESTED_TRANSACTION');
      inner.exec('BEGIN IMMEDIATE');
      busy=true;
      try {
        const previous = Number(inner.prepare("SELECT value FROM settings WHERE name='lastTime'").get().value);
        requireThat(Number.isSafeInteger(at) && at>=previous,503,'CLOCK_ROLLBACK');
        const result=callback();
        requireThat(!result || typeof result.then!=='function',500,'ASYNC_TRANSACTION');
        inner.prepare("UPDATE settings SET value=? WHERE name='lastTime'").run(String(at));
        inner.exec('COMMIT');
        return result;
      } catch (error) {
        inner.exec('ROLLBACK');
        throw error;
      } finally {
        busy=false;
      }
    },
    close() {
      inner.close();
    }
  };
}
