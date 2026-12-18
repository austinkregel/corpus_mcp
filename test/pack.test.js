import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Corpus packs, end to end through the CLI (`query.js pack` / `unpack`), each run a child process
// with its own CORPUS_* environment — config is read at import, so one process is one corpus.
// The table is written directly (no embedding model): rows in every ROW_COLUMNS column, vectors
// with fixed values, ghidra rows for the committed fixture export pairs.

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = path.resolve(here, '..');
const queryJs = path.join(pkg, 'src', 'query.js');
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'corpus-pack-'));
const DIM = 384;

/** A throwaway repo root with the fixture exports, a projects table and one saved "project". */
function makeRoot(name) {
  const root = path.join(work, name);
  const exportsDir = path.join(root, 'ghidra_exports');
  fs.mkdirSync(exportsDir, { recursive: true });
  fs.cpSync(path.join(here, 'fixtures', 'ghidra'), exportsDir, { recursive: true });
  const proj = path.join(root, 'out', 'proj');
  fs.mkdirSync(path.join(proj, 'pv1.rep', 'idata'), { recursive: true });
  fs.writeFileSync(path.join(proj, 'pv1.gpr'), '');
  fs.writeFileSync(path.join(proj, 'pv1.rep', 'idata', '~index.dat'), 'index bytes\n');
  fs.writeFileSync(path.join(proj, 'pv1.rep', 'project.prp'), Buffer.from([0, 1, 2, 3, 255]));
  fs.writeFileSync(
    path.join(root, 'projects.tsv'),
    'image_id\tproject_dir\tproject_name\tprogram\tsettings_dir\timports\tcode_blocks\n' +
      'pc-v1\tout/proj\tpv1\tprog.exe\t-\t-\t.text\n',
  );
  return root;
}

function envFor(root, db) {
  return {
    ...process.env,
    CORPUS_ENV_FILE: path.join(root, 'no.env'),
    CORPUS_REPO_ROOT: root,
    CORPUS_DB: db,
    CORPUS_TRANSCRIPTS_DIR: path.join(root, 'no-transcripts'),
    CORPUS_GHIDRA_EXPORTS: 'ghidra_exports',
    CORPUS_GHIDRA_IMAGES: 'ghidra_exports/images.tsv',
    CORPUS_GHIDRA_PROJECTS: 'projects.tsv',
  };
}

function cli(env, ...args) {
  const r = spawnSync(process.execPath, [queryJs, ...args], { env, encoding: 'utf8', cwd: pkg });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

function sha(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function row(id, source, extra = {}) {
  const [p, chunk] = id.split('#');
  const vector = Array.from({ length: DIM }, (_, j) => Math.fround(Math.sin((id.length + 1) * (j + 1) * 0.37)));
  return {
    id, source, path: p, title: p, chunk: Number(chunk), text: `text of ${id} — üñî`, text_hash: `th-${id}`,
    file_hash: `fh-${p}`, mtime: 9e12, image_id: '', image_sha256: '', va: '', images: '',
    addrs: '', meta: '', vector, ...extra,
  };
}

const ROWS = [
  row('docs/b.md#1', 'doc'),
  row('docs/a.md#0', 'doc'),
  row('docs/b.md#0', 'doc'),
  row('memory/secret.md#0', 'memory'),
  row('commit/abc#0', 'commit'),
  row('ghidra/pc-v1/0x00478120#0', 'ghidra', { image_id: 'pc-v1', image_sha256: 'x', va: '0x00478120', images: 'pc-v1', meta: '{"names":[]}' }),
  row('ghidra/pc-v10/0x00401000#0', 'ghidra', { image_id: 'pc-v10', image_sha256: 'y', va: '0x00401000', images: 'pc-v10 pc-v10-de', meta: '{}' }),
];

let srcRoot, srcDb;

before(async () => {
  srcRoot = makeRoot('src');
  srcDb = path.join(srcRoot, 'db');
  const lancedb = await import('@lancedb/lancedb');
  const db = await lancedb.connect(srcDb);
  // Two writes, so the table has history a pack must not depend on.
  const t = await db.createTable('corpus', ROWS.slice(0, 4), { mode: 'create' });
  await t.add(ROWS.slice(4));
  await t.createIndex('text', { config: lancedb.Index.fts(), replace: true });
});

after(() => fs.rmSync(work, { recursive: true, force: true }));

test('pack: same table + files give the same bytes; packed sources only; ghidra projects carried', () => {
  const env = envFor(srcRoot, srcDb);
  const a = path.join(work, 'a.zip');
  const b = path.join(work, 'b.zip');
  const r1 = cli(env, 'pack', a, '--sources', 'doc,ghidra', '--ghidra-projects');
  assert.equal(r1.code, 0, r1.stderr);
  const r2 = cli(env, 'pack', b, '--sources', 'ghidra,doc', '--ghidra-projects');
  assert.equal(r2.code, 0, r2.stderr);
  assert.equal(sha(a), sha(b));
  const res = JSON.parse(r1.stdout);
  assert.deepEqual(res.rowsBySource, { doc: 3, ghidra: 2 });
  assert.equal(res.rows, 5);
  // images.tsv + 2 export pairs + projects.tsv + .gpr + 2 .rep files
  assert.equal(res.files, 9);

  const listing = spawnSync('unzip', ['-Z1', a], { encoding: 'utf8' });
  assert.equal(listing.status, 0, listing.stderr);
  const names = listing.stdout.trim().split('\n');
  assert.equal(names[0], 'manifest.json');
  assert.deepEqual(names.slice(1, 3), ['table/rows.jsonl', 'table/vectors.f32']);
  assert.ok(names.includes('files/out/proj/pv1.rep/project.prp'));
  assert.ok(names.includes('files/projects.tsv'));
  const integrity = spawnSync('unzip', ['-tq', a], { encoding: 'utf8' });
  assert.equal(integrity.status, 0, integrity.stdout + integrity.stderr);

  const rows = spawnSync('unzip', ['-p', a, 'table/rows.jsonl'], { encoding: 'utf8' }).stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(rows.map((r) => r.id), [
    'docs/a.md#0', 'docs/b.md#0', 'docs/b.md#1', 'ghidra/pc-v1/0x00478120#0', 'ghidra/pc-v10/0x00401000#0',
  ]);
  assert.ok(rows.every((r) => !('vector' in r)));
  assert.equal(rows[0].text, 'text of docs/a.md#0 — üñî');
});

test('pack: refuses an unknown source, no source list, an existing output and an open Ghidra project', () => {
  const env = envFor(srcRoot, srcDb);
  assert.match(cli(env, 'pack', path.join(work, 'x.zip'), '--sources', 'doc,nope').stderr, /unknown source 'nope'/);
  assert.match(cli(env, 'pack', path.join(work, 'x.zip')).stderr, /list the sources to pack/);
  const existing = path.join(work, 'exists.zip');
  fs.writeFileSync(existing, '');
  assert.match(cli(env, 'pack', existing, '--sources', 'doc').stderr, /already exists/);
  const lock = path.join(srcRoot, 'out', 'proj', 'pv1.lock');
  fs.writeFileSync(lock, '');
  try {
    const r = cli(env, 'pack', path.join(work, 'locked.zip'), '--sources', 'doc,ghidra', '--ghidra-projects');
    assert.equal(r.code, 1);
    assert.match(r.stderr, /Ghidra projects are open/);
    assert.equal(fs.existsSync(path.join(work, 'locked.zip')), false);
  } finally {
    fs.rmSync(lock);
  }
});

test('unpack: rebuilds the table and files; repacking the result gives the same bytes', () => {
  const pk = path.join(work, 'rt.zip');
  assert.equal(cli(envFor(srcRoot, srcDb), 'pack', pk, '--sources', 'doc,ghidra', '--ghidra-projects').code, 0);

  const dstRoot = path.join(work, 'dst');
  fs.mkdirSync(dstRoot);
  const dstDb = path.join(dstRoot, 'db');
  const env = envFor(dstRoot, dstDb);
  const u = cli(env, 'unpack', pk);
  assert.equal(u.code, 0, u.stderr);
  const res = JSON.parse(u.stdout);
  assert.equal(res.rows, 5);
  assert.equal(res.filesWritten, 9);
  assert.equal(sha(path.join(dstRoot, 'out', 'proj', 'pv1.rep', 'project.prp')), sha(path.join(srcRoot, 'out', 'proj', 'pv1.rep', 'project.prp')));
  assert.equal(
    Math.floor(fs.statSync(path.join(dstRoot, 'ghidra_exports', 'pc-v1.functions.jsonl')).mtimeMs / 1000),
    Math.floor(fs.statSync(path.join(srcRoot, 'ghidra_exports', 'pc-v1.functions.jsonl')).mtimeMs / 1000),
  );

  const again = path.join(work, 'rt-again.zip');
  const r = cli(env, 'pack', again, '--sources', 'doc,ghidra', '--ghidra-projects');
  assert.equal(r.code, 0, r.stderr);
  assert.equal(sha(again), sha(pk));

  // The rebuilt table answers the CLI's own queries.
  const x = cli(env, 'get', 'docs/b.md');
  assert.equal(x.code, 0, x.stderr);
  assert.equal(JSON.parse(x.stdout).length, 2);
});

test('unpack: refuses an existing database and a file that differs, writing nothing', () => {
  const pk = path.join(work, 'refuse.zip');
  assert.equal(cli(envFor(srcRoot, srcDb), 'pack', pk, '--sources', 'doc,ghidra').code, 0);

  const root = path.join(work, 'conflict');
  fs.mkdirSync(path.join(root, 'ghidra_exports'), { recursive: true });
  fs.writeFileSync(path.join(root, 'ghidra_exports', 'images.tsv'), 'not the same table\n');
  const r = cli(envFor(root, path.join(root, 'db')), 'unpack', pk);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /already exist with different bytes: ghidra_exports\/images\.tsv/);
  assert.equal(fs.existsSync(path.join(root, 'db')), false);
  assert.equal(fs.existsSync(path.join(root, 'ghidra_exports', 'pc-v1.functions.jsonl')), false);

  const r2 = cli(envFor(srcRoot, srcDb), 'unpack', pk);
  assert.equal(r2.code, 1);
  assert.match(r2.stderr, /already exists; unpack builds a new database/);
});

test('unpack: a corrupted entry fails its CRC/sha check and leaves no database', () => {
  const pk = path.join(work, 'corrupt.zip');
  assert.equal(cli(envFor(srcRoot, srcDb), 'pack', pk, '--sources', 'doc').code, 0);
  const listing = spawnSync('unzip', ['-Zv', pk], { encoding: 'utf8' }).stdout;
  const m = listing.match(/Central directory entry #3:[\s\S]*?offset of local header from start of archive:\s+(\d+)/);
  assert.ok(m, 'vectors.f32 entry located');
  const buf = fs.readFileSync(pk);
  const local = Number(m[1]);
  const dataStart = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
  buf[dataStart + 5] ^= 0xff; // stored entry: flip one vector byte
  fs.writeFileSync(pk, buf);

  const root = path.join(work, 'corrupt-dst');
  fs.mkdirSync(root);
  const r = cli(envFor(root, path.join(root, 'db')), 'unpack', pk);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /CRC-32 mismatch/);
  assert.equal(fs.existsSync(path.join(root, 'db')), false);
});
