/** Deterministic ZIP writer + reader for corpus packs (`pack.js`).
 *
 * The writer emits the same bytes for the same entries in the same order: every entry carries the
 * DOS time 1980-01-01 00:00:00, Unix mode 0644, the UTF-8 name flag and no extra field beyond the
 * ZIP64 one the format requires; there are no directory entries, no comments, no data
 * descriptors. Compression is raw deflate at DEFLATE_LEVEL (`store` for incompressible payloads),
 * so the compressed bytes are fixed for one zlib build (`process.versions.zlib`).
 *
 * ZIP64 (APPNOTE 4.5.3) is used exactly where a 32-bit field cannot hold the value: in a local
 * header when the uncompressed size is within ZIP64_LOCAL_MARGIN of 0xFFFFFFFF (decided from the
 * size alone, before compressing), in the central directory for each size or offset that
 * overflows, and in the end records when the entry count, directory size or directory offset
 * overflows.
 *
 * The reader accepts the archives this writer makes: one disk, methods store/deflate, no
 * encryption, no data descriptors. Anything else is a hard failure naming the entry.
 */
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { Transform, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

export const STORE = 0;
export const DEFLATE = 8;
export const DEFLATE_LEVEL = 6;

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const U32_MAX = 0xffffffff;
const U16_MAX = 0xffff;
/** A local header gets the ZIP64 extra when the uncompressed size is this close to 4 GiB, so a
 *  deflate stream that grows past its input cannot overflow a 32-bit compressed-size field. */
const ZIP64_LOCAL_MARGIN = 0x1000000;
const DOS_TIME = 0;                      // 00:00:00
const DOS_DATE = (0 << 9) | (1 << 5) | 1; // 1980-01-01
const FLAG_UTF8 = 0x0800;
const MODE_FILE = 0o100644;
const VERSION_DEFAULT = 20;
const VERSION_ZIP64 = 45;
const MADE_BY_UNIX = 3 << 8;
const READ_CHUNK = 1 << 20;

function writeAll(fd, buf, pos) {
  let done = 0;
  while (done < buf.length) done += fs.writeSync(fd, buf, done, buf.length - done, pos + done);
}

function readExact(fd, len, pos, what) {
  const buf = Buffer.alloc(len);
  let done = 0;
  while (done < len) {
    const n = fs.readSync(fd, buf, done, len - done, pos + done);
    if (n === 0) throw new Error(`zip: unexpected end of file reading ${what} at offset ${pos + done}`);
    done += n;
  }
  return buf;
}

function u64(buf, value, off) { buf.writeBigUInt64LE(BigInt(value), off); }

/** Write `entries` ([{ name, file, method }], in the given order) to `outPath` (must not exist).
 *  Returns [{ name, method, crc32, compressedSize, size, offset }]. */
export async function writeZip(outPath, entries) {
  const names = new Set();
  for (const e of entries) {
    if (names.has(e.name)) throw new Error(`zip: duplicate entry name ${e.name}`);
    names.add(e.name);
    if (e.method !== STORE && e.method !== DEFLATE) throw new Error(`zip: entry ${e.name} has unknown method ${e.method}`);
  }
  const fd = fs.openSync(outPath, 'wx');
  const written = [];
  try {
    let pos = 0;
    for (const e of entries) {
      const name = Buffer.from(e.name, 'utf8');
      if (name.length > U16_MAX) throw new Error(`zip: entry name too long: ${e.name}`);
      const size = fs.statSync(e.file).size;
      const zip64Local = size >= U32_MAX - ZIP64_LOCAL_MARGIN;
      const header = Buffer.alloc(30 + name.length + (zip64Local ? 20 : 0));
      header.writeUInt32LE(SIG_LOCAL, 0);
      header.writeUInt16LE(zip64Local ? VERSION_ZIP64 : VERSION_DEFAULT, 4);
      header.writeUInt16LE(FLAG_UTF8, 6);
      header.writeUInt16LE(e.method, 8);
      header.writeUInt16LE(DOS_TIME, 10);
      header.writeUInt16LE(DOS_DATE, 12);
      // crc32 (14) and compressed size (18) are patched once the data is written.
      header.writeUInt32LE(zip64Local ? U32_MAX : size, 22);
      header.writeUInt16LE(name.length, 26);
      header.writeUInt16LE(zip64Local ? 20 : 0, 28);
      name.copy(header, 30);
      if (zip64Local) {
        header.writeUInt16LE(0x0001, 30 + name.length);
        header.writeUInt16LE(16, 32 + name.length);
        u64(header, size, 34 + name.length);
        // compressed size (42 + name.length) patched below.
      }
      const offset = pos;
      writeAll(fd, header, offset);
      const dataStart = offset + header.length;

      let crc = 0;
      let seen = 0;
      let compressed = 0;
      const tap = new Transform({
        transform(chunk, _enc, cb) { crc = zlib.crc32(chunk, crc); seen += chunk.length; cb(null, chunk); },
      });
      const sink = new Writable({
        write(chunk, _enc, cb) {
          try { writeAll(fd, chunk, dataStart + compressed); compressed += chunk.length; cb(); } catch (err) { cb(err); }
        },
      });
      const stages = [fs.createReadStream(e.file, { highWaterMark: READ_CHUNK }), tap];
      if (e.method === DEFLATE) stages.push(zlib.createDeflateRaw({ level: DEFLATE_LEVEL }));
      await pipeline(...stages, sink);
      if (seen !== size) throw new Error(`zip: ${e.file} changed size while being written (${size} -> ${seen} bytes)`);
      if (!zip64Local && compressed >= U32_MAX) {
        throw new Error(`zip: ${e.name} compressed to ${compressed} bytes, past the 32-bit local header field`);
      }

      const patch = Buffer.alloc(8);
      patch.writeUInt32LE(crc >>> 0, 0);
      patch.writeUInt32LE(zip64Local ? U32_MAX : compressed, 4);
      writeAll(fd, patch, offset + 14);
      if (zip64Local) {
        const c = Buffer.alloc(8);
        u64(c, compressed, 0);
        writeAll(fd, c, offset + 42 + name.length);
      }
      written.push({ name: e.name, method: e.method, crc32: crc >>> 0, compressedSize: compressed, size, offset });
      pos = dataStart + compressed;
    }

    const cdStart = pos;
    for (const w of written) {
      const name = Buffer.from(w.name, 'utf8');
      const ext = [];
      if (w.size >= U32_MAX) ext.push(w.size);
      if (w.compressedSize >= U32_MAX) ext.push(w.compressedSize);
      if (w.offset >= U32_MAX) ext.push(w.offset);
      const extraLen = ext.length ? 4 + 8 * ext.length : 0;
      const zip64 = ext.length > 0;
      const rec = Buffer.alloc(46 + name.length + extraLen);
      rec.writeUInt32LE(SIG_CENTRAL, 0);
      rec.writeUInt16LE(MADE_BY_UNIX | (zip64 ? VERSION_ZIP64 : VERSION_DEFAULT), 4);
      rec.writeUInt16LE(zip64 ? VERSION_ZIP64 : VERSION_DEFAULT, 6);
      rec.writeUInt16LE(FLAG_UTF8, 8);
      rec.writeUInt16LE(w.method, 10);
      rec.writeUInt16LE(DOS_TIME, 12);
      rec.writeUInt16LE(DOS_DATE, 14);
      rec.writeUInt32LE(w.crc32, 16);
      rec.writeUInt32LE(w.compressedSize >= U32_MAX ? U32_MAX : w.compressedSize, 20);
      rec.writeUInt32LE(w.size >= U32_MAX ? U32_MAX : w.size, 24);
      rec.writeUInt16LE(name.length, 28);
      rec.writeUInt16LE(extraLen, 30);
      rec.writeUInt16LE(0, 32); // comment length
      rec.writeUInt16LE(0, 34); // disk number start
      rec.writeUInt16LE(0, 36); // internal attributes
      rec.writeUInt32LE((MODE_FILE << 16) >>> 0, 38);
      rec.writeUInt32LE(w.offset >= U32_MAX ? U32_MAX : w.offset, 42);
      name.copy(rec, 46);
      if (zip64) {
        let o = 46 + name.length;
        rec.writeUInt16LE(0x0001, o);
        rec.writeUInt16LE(8 * ext.length, o + 2);
        o += 4;
        for (const v of ext) { u64(rec, v, o); o += 8; }
      }
      writeAll(fd, rec, pos);
      pos += rec.length;
    }
    const cdSize = pos - cdStart;
    const count = written.length;

    if (count >= U16_MAX || cdSize >= U32_MAX || cdStart >= U32_MAX) {
      const z = Buffer.alloc(56);
      z.writeUInt32LE(SIG_ZIP64_EOCD, 0);
      u64(z, 44, 4);
      z.writeUInt16LE(MADE_BY_UNIX | VERSION_ZIP64, 12);
      z.writeUInt16LE(VERSION_ZIP64, 14);
      z.writeUInt32LE(0, 16);
      z.writeUInt32LE(0, 20);
      u64(z, count, 24);
      u64(z, count, 32);
      u64(z, cdSize, 40);
      u64(z, cdStart, 48);
      const zipEocdAt = pos;
      writeAll(fd, z, pos);
      pos += z.length;
      const loc = Buffer.alloc(20);
      loc.writeUInt32LE(SIG_ZIP64_LOCATOR, 0);
      loc.writeUInt32LE(0, 4);
      u64(loc, zipEocdAt, 8);
      loc.writeUInt32LE(1, 16);
      writeAll(fd, loc, pos);
      pos += loc.length;
    }
    const end = Buffer.alloc(22);
    end.writeUInt32LE(SIG_EOCD, 0);
    end.writeUInt16LE(0, 4);
    end.writeUInt16LE(0, 6);
    end.writeUInt16LE(count >= U16_MAX ? U16_MAX : count, 8);
    end.writeUInt16LE(count >= U16_MAX ? U16_MAX : count, 10);
    end.writeUInt32LE(cdSize >= U32_MAX ? U32_MAX : cdSize, 12);
    end.writeUInt32LE(cdStart >= U32_MAX ? U32_MAX : cdStart, 16);
    end.writeUInt16LE(0, 20);
    writeAll(fd, end, pos);
  } finally {
    fs.closeSync(fd);
  }
  return written;
}

/** Read the central directory of `zipPath`: [{ name, method, crc32, compressedSize, size, offset }]
 *  in directory order. */
export function readZipIndex(zipPath) {
  const fd = fs.openSync(zipPath, 'r');
  try {
    const fileSize = fs.fstatSync(fd).size;
    if (fileSize < 22) throw new Error(`zip: ${zipPath} is too small to be a zip (${fileSize} bytes)`);
    // The writer never writes a comment, so the end record is the last 22 bytes.
    const end = readExact(fd, 22, fileSize - 22, 'end of central directory');
    if (end.readUInt32LE(0) !== SIG_EOCD) throw new Error(`zip: ${zipPath} has no end-of-central-directory record in its last 22 bytes (not a corpus pack)`);
    if (end.readUInt16LE(4) !== 0 || end.readUInt16LE(6) !== 0) throw new Error(`zip: ${zipPath} spans several disks`);
    let count = end.readUInt16LE(10);
    let cdSize = end.readUInt32LE(12);
    let cdStart = end.readUInt32LE(16);
    if (count === U16_MAX || cdSize === U32_MAX || cdStart === U32_MAX) {
      const loc = readExact(fd, 20, fileSize - 42, 'zip64 end-of-central-directory locator');
      if (loc.readUInt32LE(0) !== SIG_ZIP64_LOCATOR) throw new Error(`zip: ${zipPath} needs a zip64 locator and has none`);
      const z = readExact(fd, 56, Number(loc.readBigUInt64LE(8)), 'zip64 end of central directory');
      if (z.readUInt32LE(0) !== SIG_ZIP64_EOCD) throw new Error(`zip: ${zipPath} zip64 locator points at no zip64 end record`);
      count = Number(z.readBigUInt64LE(32));
      cdSize = Number(z.readBigUInt64LE(40));
      cdStart = Number(z.readBigUInt64LE(48));
    }
    const cd = readExact(fd, cdSize, cdStart, 'central directory');
    const out = [];
    let o = 0;
    for (let i = 0; i < count; i++) {
      if (cd.readUInt32LE(o) !== SIG_CENTRAL) throw new Error(`zip: ${zipPath} central directory entry ${i} has a bad signature`);
      const flags = cd.readUInt16LE(o + 8);
      const method = cd.readUInt16LE(o + 10);
      const crc32 = cd.readUInt32LE(o + 16);
      let compressedSize = cd.readUInt32LE(o + 20);
      let size = cd.readUInt32LE(o + 24);
      const nameLen = cd.readUInt16LE(o + 28);
      const extraLen = cd.readUInt16LE(o + 30);
      const commentLen = cd.readUInt16LE(o + 32);
      let offset = cd.readUInt32LE(o + 42);
      const name = cd.toString('utf8', o + 46, o + 46 + nameLen);
      if (flags & 0x0001) throw new Error(`zip: entry ${name} is encrypted`);
      if (flags & 0x0008) throw new Error(`zip: entry ${name} uses a data descriptor (not written by this tool)`);
      if (method !== STORE && method !== DEFLATE) throw new Error(`zip: entry ${name} has unsupported method ${method}`);
      let e = o + 46 + nameLen;
      const extraEnd = e + extraLen;
      while (e < extraEnd) {
        const id = cd.readUInt16LE(e);
        const len = cd.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let z = e + 4;
          if (size === U32_MAX) { size = Number(cd.readBigUInt64LE(z)); z += 8; }
          if (compressedSize === U32_MAX) { compressedSize = Number(cd.readBigUInt64LE(z)); z += 8; }
          if (offset === U32_MAX) { offset = Number(cd.readBigUInt64LE(z)); z += 8; }
        }
        e += 4 + len;
      }
      out.push({ name, method, crc32, compressedSize, size, offset });
      o = extraEnd + commentLen;
    }
    return out;
  } finally {
    fs.closeSync(fd);
  }
}

/** Stream one entry's uncompressed bytes into `dest` (a Writable), checking its CRC-32 and size.
 *  Returns the sha256 (hex) of the bytes written. */
export async function extractEntry(zipPath, entry, dest) {
  const fd = fs.openSync(zipPath, 'r');
  let dataStart;
  try {
    const h = readExact(fd, 30, entry.offset, `local header of ${entry.name}`);
    if (h.readUInt32LE(0) !== SIG_LOCAL) throw new Error(`zip: entry ${entry.name} local header has a bad signature`);
    dataStart = entry.offset + 30 + h.readUInt16LE(26) + h.readUInt16LE(28);
  } finally {
    fs.closeSync(fd);
  }
  let crc = 0;
  let seen = 0;
  const hash = crypto.createHash('sha256');
  const tap = new Transform({
    transform(chunk, _enc, cb) { crc = zlib.crc32(chunk, crc); seen += chunk.length; hash.update(chunk); cb(null, chunk); },
  });
  const stages = [];
  if (entry.compressedSize > 0) {
    stages.push(fs.createReadStream(zipPath, { start: dataStart, end: dataStart + entry.compressedSize - 1, highWaterMark: READ_CHUNK }));
  } else {
    stages.push(async function* empty() {});
  }
  if (entry.method === DEFLATE) stages.push(zlib.createInflateRaw());
  await pipeline(...stages, tap, dest);
  if (seen !== entry.size) throw new Error(`zip: entry ${entry.name} inflated to ${seen} bytes, directory says ${entry.size}`);
  if ((crc >>> 0) !== entry.crc32) throw new Error(`zip: entry ${entry.name} CRC-32 mismatch`);
  return hash.digest('hex');
}
