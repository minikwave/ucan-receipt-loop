// SQLite ReplayStore on node:sqlite (Node >= 22.13 without a flag; still marked experimental by Node, so
// it lives in its own entry point `ucan-varsig-eip712/sqlite` and importing the main package never loads it).
// Durable across process crash / reopen: every write is a single autocommitted statement in WAL mode.
import { DatabaseSync } from 'node:sqlite';
import { toHex0x } from './bytes.ts';
import type { ReplayStore } from './store.ts';

export class SqliteReplayStore implements ReplayStore {
  readonly db: DatabaseSync;
  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS revoked (cid TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS nonces (iss TEXT NOT NULL, nonce TEXT NOT NULL, exp INTEGER, seen_at INTEGER NOT NULL,
        PRIMARY KEY (iss, nonce)) STRICT;
    `);
  }
  isRevoked(cid: string): boolean {
    return this.db.prepare('SELECT 1 FROM revoked WHERE cid = ?').get(cid) !== undefined;
  }
  revoke(cid: string, at = 0): void {
    this.db.prepare('INSERT OR IGNORE INTO revoked (cid, at) VALUES (?, ?)').run(cid, at);
  }
  consumeNonce(iss: string, nonce: Uint8Array, exp: number | null, now: number): boolean {
    const r = this.db.prepare('INSERT OR IGNORE INTO nonces (iss, nonce, exp, seen_at) VALUES (?, ?, ?, ?)').run(iss, toHex0x(nonce), exp, now);
    return Number(r.changes) === 1;
  }
  purgeExpired(now: number): number {
    // exp is inclusive (v0.2.1): purge only once now > exp, while the invocation can no longer verify.
    return Number(this.db.prepare('DELETE FROM nonces WHERE exp IS NOT NULL AND exp < ?').run(now).changes);
  }
  close(): void {
    this.db.close();
  }
}
