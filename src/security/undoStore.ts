import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface UndoEntry {
  id: string;
  timestamp: string;
  filePath: string;
  action: 'write' | 'edit' | 'delete' | 'move';
  existedBefore: boolean;
  backupFile?: string;
  sha256Before?: string;
  movedTo?: string;
}

export class UndoStore {
  private readonly dir: string;
  private readonly maxSnapshots: number;
  private entries: UndoEntry[] = [];

  constructor(dir: string, maxSnapshots = 50) {
    this.dir = dir;
    this.maxSnapshots = maxSnapshots;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
  }

  public snapshot(
    filePath: string,
    action: UndoEntry['action'],
    movedTo?: string
  ): UndoEntry {
    const id = crypto.randomUUID();
    const existedBefore = fs.existsSync(filePath);
    let backupFile: string | undefined;
    let sha256Before: string | undefined;

    if (existedBefore && fs.statSync(filePath).isFile()) {
      const data = fs.readFileSync(filePath);
      sha256Before = crypto.createHash('sha256').update(data).digest('hex');
      backupFile = path.join(this.dir, `${id}.bak`);
      fs.writeFileSync(backupFile, data, { mode: 0o600 });
    }

    const entry: UndoEntry = {
      id,
      timestamp: new Date().toISOString(),
      filePath,
      action,
      existedBefore,
      backupFile,
      sha256Before,
      movedTo,
    };

    this.entries.push(entry);
    this.prune();
    return entry;
  }

  public undo(targetPath?: string): { restored: UndoEntry; message: string } {
    const idx = targetPath
      ? findLastIndex(this.entries, (e) => e.filePath === targetPath || e.movedTo === targetPath)
      : this.entries.length - 1;

    if (idx < 0) {
      throw new Error(
        targetPath
          ? `No undo snapshot found for ${targetPath}`
          : 'No undo snapshots available.'
      );
    }

    const [entry] = this.entries.splice(idx, 1);
    if (!entry) {
      throw new Error('Failed to pop undo snapshot.');
    }

    if (entry.action === 'move' && entry.movedTo && fs.existsSync(entry.movedTo)) {
      fs.mkdirSync(path.dirname(entry.filePath), { recursive: true });
      fs.renameSync(entry.movedTo, entry.filePath);
      this.removeBackup(entry);
      return {
        restored: entry,
        message: `Moved ${entry.movedTo} back to ${entry.filePath}`,
      };
    }

    if (!entry.existedBefore) {
      if (fs.existsSync(entry.filePath)) {
        fs.unlinkSync(entry.filePath);
      }
      this.removeBackup(entry);
      return {
        restored: entry,
        message: `Removed newly created file ${entry.filePath}`,
      };
    }

    if (!entry.backupFile || !fs.existsSync(entry.backupFile)) {
      throw new Error(`Backup file missing for snapshot ${entry.id}`);
    }

    fs.mkdirSync(path.dirname(entry.filePath), { recursive: true });
    const data = fs.readFileSync(entry.backupFile);
    const tmp = `${entry.filePath}.undo.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmp, data);
    fs.renameSync(tmp, entry.filePath);
    this.removeBackup(entry);

    return {
      restored: entry,
      message: `Restored ${entry.filePath} from snapshot ${entry.id} (${entry.timestamp})`,
    };
  }

  public listRecent(limit = 20): UndoEntry[] {
    return this.entries.slice(-limit).reverse();
  }

  private prune(): void {
    while (this.entries.length > this.maxSnapshots) {
      const oldest = this.entries.shift();
      if (oldest) this.removeBackup(oldest);
    }
  }

  private removeBackup(entry: UndoEntry): void {
    if (entry.backupFile && fs.existsSync(entry.backupFile)) {
      try {
        fs.unlinkSync(entry.backupFile);
      } catch {
        // ignore cleanup errors
      }
    }
  }
}

function findLastIndex<T>(arr: T[], predicate: (item: T) => boolean): number {
  for (let i = arr.length - 1; i >= 0; i--) {
    const item = arr[i];
    if (item !== undefined && predicate(item)) {
      return i;
    }
  }
  return -1;
}
