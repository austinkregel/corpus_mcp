import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// corpus_system over a throwaway tree: the inputs are written as the tools write them (Ghidra export,
// annotate, rtti, slot census, port index, a handover, a hits.tsv). The facts are HANDOVER_HELI_AI_2
// §2's shape: HeliAttack calls the ring push and the slot thunk 0x55BFD0, whose native body (in two
// dumps) calls a further function.

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'corpus-system-'));
process.env.CORPUS_ENV_FILE = path.join(root, 'no.env');
process.env.CORPUS_REPO_ROOT = root;
process.env.CORPUS_GHIDRA_EXPORTS = 'exports';
process.env.CORPUS_EXEMAP_EXPORTS = 'exemap';
process.env.CORPUS_RIG_RUNS = 'runs';
process.env.CORPUS_PACKETS_DIR = 'handoff/parity/packets';
process.env.CORPUS_HANDOFF_DIR = 'handoff';
process.env.CORPUS_EXE = 'exe/fixture.exe';

const fn = (va, name, callees, extra = {}) => JSON.stringify({ kind: 'function', va, name, name_source: 'DEFAULT', block: '.text', size: 16, thunk: false, thunk_target: null, callers: [], callees, decomp: `void ${name}(void) {}`, decomp_error: null, ...extra });
const write = (p, text) => { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), text); };

/** A 32-bit PE: `.text` (RVA 0x1000), `.rdata` (VA 0x00B92000, 0x2A000 bytes, holding 2.0 at 0x00B92874 and 0.5
 *  at 0x00BBB99C), `.bss` (VA 0x00C00000, no file bytes). ImageBase 0x00400000. */
function buildPe() {
  const RAW = 0x400, TEXT_RAW = 0x200;
  const rdataVa = 0x00b92000, rdataSize = 0x2a000;
  const buf = Buffer.alloc(RAW + TEXT_RAW + rdataSize);
  buf.write('MZ', 0, 'latin1');
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write('PE\0\0', 0x80, 'latin1');
  buf.writeUInt16LE(0x14c, 0x84);
  buf.writeUInt16LE(3, 0x86);
  buf.writeUInt16LE(0xe0, 0x94);
  buf.writeUInt16LE(0x10b, 0x98);
  buf.writeUInt32LE(0x00400000, 0x98 + 28);
  const sections = [['.text', 0x1000, 0x1000, TEXT_RAW, RAW], ['.rdata', 0x00792000, rdataSize, rdataSize, RAW + TEXT_RAW], ['.bss', 0x00800000, 0x1000, 0, 0]];
  sections.forEach(([name, rva, vsize, rawSize, rawPtr], i) => {
    const s = 0x98 + 0xe0 + i * 40;
    buf.write(name, s, 'latin1');
    buf.writeUInt32LE(vsize, s + 8);
    buf.writeUInt32LE(rva, s + 12);
    buf.writeUInt32LE(rawSize, s + 16);
    buf.writeUInt32LE(rawPtr, s + 20);
  });
  const at = (va) => RAW + TEXT_RAW + (va - rdataVa);
  buf.writeFloatLE(2.0, at(0x00b92874));
  buf.writeFloatLE(0.5, at(0x00bbb99c));
  return buf;
}
fs.mkdirSync(path.join(root, 'exe'), { recursive: true });
fs.writeFileSync(path.join(root, 'exe/fixture.exe'), buildPe());

write('exports/pc-v10.functions.jsonl', [
  JSON.stringify({ kind: 'image', image_id: 'pc-v10', program_sha256: 'x', functions: 5 }),
  fn('0x0054aeb0', 'FUN_0054aeb0', ['0x00538c00', '0x0055bfd0', '*0x00bb0010', 'ext:KERNEL32.DLL!Sleep']),
  fn('0x00538c00', 'FUN_00538c00', []),
  fn('0x0055bfd0', 'thunk_FUN_024e9500', [], { thunk: true, thunk_target: '0x024e9500', size: 6 }),
  fn('0x00600000', 'FUN_00600000', []),
  fn('0x00700000', 'FUN_00700000', ['0x02a30000', '?', '*stack:0x10']),
  fn('0x02a30000', 'thunk_FUN_02a30028', ['0x00600000'], { block: '.securom' }),
  // A root with two callers (one whose decomp calls it under a condition; one with no function) and two
  // data constants its decomp names.
  fn('0x00587240', 'FUN_00587240', [], {
    callers: [{ site: '0x00578888', function: '0x00578870' }, { site: '0x00579000', function: null }, { site: '0x00579100', function: '0x00609999' }],
    decomp: 'void FUN_00587240(int agent)\n{\n  float fVar1;\n  fVar1 = _DAT_00b92874 * DAT_00bbb99c;\n  return;\n}',
  }),
  fn('0x00578870', 'FUN_00578870', ['0x00587240'], {
    decomp: 'void FUN_00578870(int agent)\n{\n  int seat;\n  seat = FUN_00544380(agent);\n  if ((seat == 0) || (seat == 6) || (seat == 7)) {\n    FUN_00587240(agent);\n  }\n  return;\n}',
  }),
  // The SecuROM split behind a prologue: push ebp; mov ebp,esp; and esp,-8; jmp [0x02455B38] (not a thunk in Ghidra).
  fn('0x005873e0', 'FUN_005873e0', ['0x00587240']),
  JSON.stringify({ kind: 'end', functions: 9 }),
].join('\n') + '\n');
write('exports/pc-v10.annotate.jsonl', [
  JSON.stringify({ kind: 'image', image_id: 'pc-v10' }),
  JSON.stringify({ va: '0x0054aeb0', names: [{ name: 'FUN_0054aeb0', source: 'ghidra:DEFAULT' }, { name: 'HeliAttack::act', source: 'table' }], translations: [{ image: 'pc-v11', va: '0x0054af10', direct: true }, { image: 'x360-retail', va: '0x82400000', direct: true }] }),
].join('\n') + '\n');
write('exemap/pc-v10.rtti.tsv', 'abi\traw_name\tclass\tvtable\tsubobject_offset\tslot\tfunction\tdeleting_destructor\nmsvc\t.?AVX@@\tX\t0x00bb0000\t0\t4\t0x00700000\t0\n');
write('exemap/pc-v10.slot_census.tsv', [
  '# slot-census image=x functions=y dumps=2',
  '# dump 0 chris-jacobs-flying-winch dumps/fw.dmp',
  '# dump 1 chris-jacobs-mid-mission dumps/mm.dmp',
  'thunk\tname\tslot\tinit\tcensus\thead\tprologue\tchris-jacobs-flying-winch\tchris-jacobs-mid-mission',
  '0x0055BFD0\tthunk_FUN_024e9500\t0x0245A460\t0x024E9500\tnative 0x0248F8A0 in chris-jacobs-flying-winch\tplain 83ec40568bb09c030000\t0\tnative 0x0248F8A0\tinit',
  '0x005873E0\tFUN_005873e0\t0x02455B38\t0x024B8490\tnative 0x00588466 in chris-jacobs-mid-mission\tplain 83ec10568bf1\t6\tstub 0x024B8490\tnative 0x00588466',
].join('\n') + '\n');
write('exemap/pc-v10.port_index.tsv', [
  '# port-index image=pc-v10 crates=/x/crates game_crates=24 files=734',
  'va\tfunction\tclass\tkind\tcrate\tsite\titem',
  '0x0054aeb0\t0x0054aeb0\tfunction\tcode\tmercs2_ai\tmercs2_ai/src/actions.rs:102\t',
  '0x00538c00\t0x00538c00\tfunction\tcites\tmercs2_engine\tmercs2_engine/src/gameplay.rs:852\tpost_controls',
  '0x00538c10\t0x00538c00\tinside\tunported\tmercs2_engine\tmercs2_engine/src/gameplay.rs:900\tpost_controls',
  '0x00548f70\t-\tdata\tcode\tmercs2_ai\tmercs2_ai/src/actions.rs:101\t',
].join('\n') + '\n');
write('handoff/parity/HANDOVER_HELI_AI_2.md', '0x55BFD0 is `jmp [0x245A460]`; HeliAttack 0x54AEB0.\n');
write('handoff/parity/packets/old.md', 'FUN_00600000\n'); // a packet is not a citation
write('runs/vehicles/heli_settle_probe/1217_215929/original/hits.tsv', 'va\tname\tcalls\tframes\n0x0054AEB0\tHeliAttack\t0\t0\n0x00538C00\tring\t120\t60\n');

const listing = '-- block 0x0248f8a0\n  248f8a0: sub esp,0x40\n  248f8d2: push 0x248f8ec\n  248f8d7: jmp 0x00600000 <FUN_00600000>\n     (call 0x600000 <FUN_00600000>, returns to 0x248f8ec)\n  248f900: jmp [0x5000]\n     -> 0x77c44890\n';

test('parsers, status and the listing calls', async () => {
  const s = await import('../src/system.js');
  assert.equal(s.portStatus([]), 'none');
  assert.equal(s.portStatus([{ kind: 'code' }]), 'named-in-code');
  assert.equal(s.portStatus([{ kind: 'cites' }, { kind: 'unported' }]), 'partial');
  assert.equal(s.portStatus([{ kind: 'cites' }, { kind: 'stand-in' }]), 'stand-in');
  assert.deepEqual(s.listingCallees(listing), [0x600000, 0x77c44890]);
  assert.throws(() => s.parseExport('{"kind":"function","va":"0x00400000","callees":[],"callers":[]}\n', 'f'), /truncated/);
  assert.throws(() => s.parseExport('{"kind":"function","va":"0x00400000","callees":[]}\n{"kind":"end"}\n', 'f'), /callers is not an array/);
  const c = s.parseCensus(fs.readFileSync(path.join(root, 'exemap/pc-v10.slot_census.tsv'), 'utf8'));
  assert.deepEqual(c.thunks.get(0x55bfd0).natives, [{ addr: 0x248f8a0, dumps: ['chris-jacobs-flying-winch'] }]);
  assert.equal(c.dumps.get('chris-jacobs-mid-mission'), 'dumps/mm.dmp');
});

test('system: the closure through calls, a vtable slot and a slot body, joined and written', async () => {
  const { system } = await import('../src/system.js');
  const disasmed = [];
  const p = await system({
    image: 'pc-v10', roots: ['FUN_0054aeb0'], name: 'heli_attack', scene: 'vehicles/heli_settle_probe',
    mentions: async () => new Map([['0054aeb0', new Map([['docs/reverse_engineer/ai_code_map.md', 'doc']])]]),
    disasm: (dump, addr) => { disasmed.push([dump, addr]); return listing; },
  });
  const by = new Map(p.items.map((i) => [i.va, i]));
  // 0x600000 is first reached through the slot body (distance 3, as through the function in .securom).
  assert.deepEqual([...by.keys()], ['0x0054aeb0', '0x00538c00', '0x0055bfd0', '0x00700000', '0x0248f8a0', '0x02a30000', '0x00600000']);
  assert.equal(by.get('0x02a30000').kind, 'function (.securom)');
  assert.equal(by.get('0x00700000').unresolved, 2);
  assert.equal(by.get('0x0054aeb0').unresolved, 0);
  assert.equal(by.get('0x00700000').via, 'vtable X slot 0x00bb0010');
  assert.equal(by.get('0x0055bfd0').slot.census, 'native 0x0248F8A0 in chris-jacobs-flying-winch');
  assert.equal(by.get('0x0248f8a0').kind, 'slot body');
  // The slot body during the walk, then the root's own instructions.
  assert.deepEqual(disasmed, [['dumps/fw.dmp', 0x248f8a0], ['dumps/fw.dmp', 0x54aeb0]]);
  assert.equal(by.get('0x0054aeb0').code.dump, 'chris-jacobs-flying-winch');
  assert.equal(by.get('0x00538c00').port.status, 'partial');
  assert.deepEqual(by.get('0x00538c00').port.sites, ['cites mercs2_engine/src/gameplay.rs:852 post_controls', 'unported mercs2_engine/src/gameplay.rs:900 post_controls']);
  assert.deepEqual(by.get('0x0054aeb0').twins, ['x360-retail 0x82400000']);
  assert.deepEqual(by.get('0x0054aeb0').names, ['FUN_0054aeb0', 'HeliAttack::act']);
  assert.deepEqual(by.get('0x0054aeb0').docs, ['doc docs/reverse_engineer/ai_code_map.md', 'handoff handoff/parity/HANDOVER_HELI_AI_2.md']);
  assert.deepEqual(by.get('0x00600000').docs, []);
  assert.equal(by.get('0x00538c00').hits.calls, '120');
  assert.equal(by.get('0x0054aeb0').hits.calls, '0');
  assert.equal(by.get('0x00700000').hits, null);
  assert.equal(p.totals.functions, 7);
  assert.equal(p.totals.unresolvedCalls, 2);
  assert.equal(p.totals.nativeSlots, 1);
  const md = fs.readFileSync(path.join(root, p.written), 'utf8');
  assert.match(md, /Native body from dump chris-jacobs-flying-winch/);
  assert.match(md, /\| 0x0055bfd0 \| 1 \| slot thunk: native 0x0248F8A0/);
});

test('system: code outside .text is walked like any other (a function SecuROM moved calls on into the game)', async () => {
  const { system, walk, parseExport } = await import('../src/system.js');
  // 0x700000 (.text) calls 0x2A30000 (.securom), whose only callee is 0x600000 (.text): no other path reaches it.
  const p = await system({ image: 'pc-v10', roots: ['0x00700000'], write: false, mentions: async () => new Map(), disasm: () => '' });
  assert.deepEqual(p.items.map((i) => [i.va, i.dist, i.via, i.kind]), [
    ['0x00700000', 0, 'root', 'function'],
    ['0x02a30000', 1, 'call', 'function (.securom)'],
    ['0x00600000', 2, 'call', 'function'],
  ]);
  // The function outside .text is port work like the rest: it is its caller's open callee, and comes before it.
  assert.deepEqual(p.order.map((r) => [r.va, r.openCallees]), [['0x00600000', []], ['0x02a30000', ['0x00600000']], ['0x00700000', ['0x02a30000']]]);
  // No block ends the walk: Stext, Sdata, Sitext and .data functions pass their callees on too.
  for (const block of ['Stext', 'Sdata', 'Sitext', '.data', '.securom']) {
    const fns = parseExport([fn('0x00400000', 'a', ['0x02000000']), fn('0x02000000', 'b', ['0x00400010'], { block }), fn('0x00400010', 'c', []), JSON.stringify({ kind: 'end' })].join('\n') + '\n', block);
    assert.deepEqual(walk({ fns, roots: [0x400000] }).nodes.map((n) => n.va), [0x400000, 0x2000000, 0x400010], block);
  }
});

test('system: a missing input names the command that makes it', async () => {
  const { system } = await import('../src/system.js');
  await assert.rejects(system({ image: 'pc-v11', roots: ['0x1'], write: false, mentions: async () => new Map() }), /ghidra_export_functions\.sh pc-v11/);
  await assert.rejects(system({ image: 'pc-v10', roots: ['0x00300000'], write: false, mentions: async () => new Map() }), /neither a function of the export nor in the image/);
});

test('system: a root Ghidra made no function for is read from a dump', async () => {
  const { system } = await import('../src/system.js');
  const read = [];
  const p = await system({
    image: 'pc-v10', roots: ['0x00548f70'], write: false, mentions: async () => new Map(),
    disasm: (dump, addr) => { read.push([dump, addr]); return '-- block 0x00548f70\n  548f70: call 0x00538c00 <FUN_00538c00>\n  548f75: ret\n'; },
  });
  assert.deepEqual(read, [['dumps/fw.dmp', 0x548f70]]);
  assert.deepEqual(p.items.map((i) => [i.va, i.kind]), [['0x00548f70', 'not in the export'], ['0x00538c00', 'function']]);
  // Its port-index row is a `data` row (no function holds it), keyed by its own address.
  assert.deepEqual(p.items[0].port, { status: 'named-in-code', tested: false, sites: ['code mercs2_ai/src/actions.rs:101'] });
});

test('work order: callees first, each with its open callees, its tests and its runs', async () => {
  const { system, workOrder, portTested, renderOrder } = await import('../src/system.js');
  const p = await system({
    image: 'pc-v10', roots: ['FUN_0054aeb0'], name: 'heli_order', scene: 'vehicles/heli_settle_probe',
    mentions: async () => new Map(), disasm: () => listing,
  });
  const at = new Map(p.order.map((r) => [r.va, r]));
  // Every function comes after the callees it has in the closure.
  assert.deepEqual(p.order.map((r) => r.va), ['0x00538c00', '0x00600000', '0x0248f8a0', '0x0055bfd0', '0x02a30000', '0x00700000', '0x0054aeb0']);
  assert.deepEqual(p.order.map((r) => r.order), [1, 2, 3, 4, 5, 6, 7]);
  // The root's open callees: the partial ring push, the slot thunk and the vtable target (none in the port).
  assert.deepEqual(at.get('0x0054aeb0').openCallees, ['0x00538c00', '0x0055bfd0', '0x00700000']);
  // A function outside .text is port work like any other: 0x700000's callee in .securom is open.
  assert.deepEqual(at.get('0x00700000').openCallees, ['0x02a30000']);
  assert.equal(at.get('0x0054aeb0').port, 'named-in-code');
  assert.equal(at.get('0x00538c00').runs, '120');
  assert.equal(at.get('0x00700000').runs, null);
  const tsv = fs.readFileSync(path.join(root, p.orderWritten), 'utf8').split('\n');
  assert.match(tsv[0], /^# work-order name=heli_order image=pc-v10 roots=0x0054aeb0 depth=full functions=7$/);
  assert.equal(tsv[2], 'order\tva\tnames\tkind\tsize\tport\ttested\topen_callees\tcycle\truns');
  assert.equal(tsv[3], '1\t0x00538c00\tFUN_00538c00\tfunction\t16\tpartial\tno\t-\t-\t120');
  assert.equal(tsv.at(-2), '7\t0x0054aeb0\tFUN_0054aeb0 / HeliAttack::act\tfunction\t16\tnamed-in-code\tno\t0x00538c00 0x0055bfd0 0x00700000\t-\t0');
  assert.match(fs.readFileSync(path.join(root, p.written), 'utf8'), /handoff\/parity\/packets\/heli_order\.order\.tsv/);

  // A cycle: the call back into a function still open is named on the caller, and both are listed once.
  const item = (va) => ({ va, names: [va], kind: 'function', size: 1, port: { status: 'none', tested: false }, hits: undefined });
  const cyc = workOrder([item('0x00000001'), item('0x00000002'), item('0x00000003')], [[1, 2, 'call'], [2, 3, 'call'], [3, 1, 'call'], [1, 1, 'call']]);
  assert.deepEqual(cyc.map((r) => [r.va, r.cycle]), [['0x00000003', ['0x00000001']], ['0x00000002', []], ['0x00000001', []]]);
  assert.equal(renderOrder({ name: 'c', image: 'i', roots: ['0x00000001'], depth: 'full', totals: {}, sources: { portIndex: 'x' }, order: cyc }).split('\n')[3], '1\t0x00000003\t0x00000003\tfunction\t1\tnone\tno\t0x00000001\t0x00000001\t-');

  // A test names a function through a `tests` module or a file under `tests/`.
  assert.equal(portTested([{ site: 'mercs2_ai/src/actions.rs:9', item: 'act' }]), false);
  assert.equal(portTested([{ site: 'mercs2_ai/src/actions.rs:900', item: 'tests::the_act_matches' }]), true);
  assert.equal(portTested([{ site: 'mercs2_ai/tests/act_retail.rs:12', item: '' }]), true);
  assert.equal(portTested(undefined), false);
});

test('census: the prologue column is the frame setup before the jump; a header without it is refused', async () => {
  const s = await import('../src/system.js');
  const c = s.parseCensus(fs.readFileSync(path.join(root, 'exemap/pc-v10.slot_census.tsv'), 'utf8'));
  assert.equal(c.thunks.get(0x5873e0).prologue, 6);
  assert.equal(c.thunks.get(0x5873e0).slot, 0x02455b38);
  assert.deepEqual(c.thunks.get(0x5873e0).natives, [{ addr: 0x588466, dumps: ['chris-jacobs-mid-mission'] }]);
  assert.equal(c.thunks.get(0x55bfd0).prologue, 0);
  assert.throws(() => s.parseCensus('thunk\tname\tslot\tinit\tcensus\thead\tchris\n'), /re-run mercs2_probe slot-census/);
});

test('callers: the lines that call the root, with the condition they run under', async () => {
  const { callSites } = await import('../src/system.js');
  const decomp = 'void FUN_00578870(int agent)\n{\n  int seat;\n  seat = FUN_00544380(agent);\n  if ((seat == 0) || (seat == 6) || (seat == 7)) {\n    FUN_00587240(agent);\n  }\n  return;\n}';
  const [site] = callSites(decomp, ['FUN_00587240']);
  assert.equal(site.line, 6);
  assert.ok(site.text.includes('4:   seat = FUN_00544380(agent);'), site.text.join('\n'));
  assert.ok(site.text.includes('5:   if ((seat == 0) || (seat == 6) || (seat == 7)) {'), site.text.join('\n'));
  assert.ok(site.text.at(-1).startsWith('6:     FUN_00587240(agent);'), site.text.join('\n'));
  assert.deepEqual(callSites(decomp, ['FUN_00599999']), []);
});

test('system: a root lists its callers, the decomp to the depth, and the data constants its decomp names', async () => {
  const { system, renderMarkdown, fmtF32 } = await import('../src/system.js');
  const p = await system({ image: 'pc-v10', roots: ['0x00587240'], depth: 1, write: false, mentions: async () => new Map(), disasm: () => '' });
  const r = p.items[0];
  assert.equal(r.va, '0x00587240');
  assert.deepEqual(r.callers.map((c) => [c.function, c.name ?? null]), [['0x00578870', 'FUN_00578870'], [null, null], ['0x00609999', null]]);
  assert.equal(r.callers[0].sites.length, 1);
  assert.match(r.callers[0].sites[0].text.join('\n'), /seat = FUN_00544380/);
  assert.equal(r.callers[1].note, 'no function of the export holds the call site');
  assert.equal(r.callers[2].note, 'the caller 0x00609999 is not in the export');
  assert.deepEqual(r.constants.map((k) => [k.va, k.section, fmtF32(k.f32)]), [[0x00b92874, '.rdata', '2.0'], [0x00bbb99c, '.rdata', '0.5']]);
  assert.equal(r.constants[0].u32, 0x40000000);
  // depth 1: the root's decomp is shown; a callee beyond the depth has none.
  assert.ok(r.decomp.includes('_DAT_00b92874'));
  const md = renderMarkdown(p);
  assert.match(md, /callers \(3\)/);
  assert.match(md, /0x00b92874 \.rdata: u32 0x40000000, f32 2\.0/);
  assert.match(md, /from 0x00578870 FUN_00578870, call site 0x00578888/);
  assert.equal(r.callersTotal, 3);
  assert.doesNotMatch(md, /more callers are not listed/);
});

test('system: a root with more callers than the limit lists the first ones and counts the rest', async () => {
  const { system, renderMarkdown } = await import('../src/system.js');
  const p = await system({ image: 'pc-v10', roots: ['0x00587240'], depth: 1, maxCallers: 2, write: false, mentions: async () => new Map(), disasm: () => '' });
  const r = p.items[0];
  assert.deepEqual(r.callers.map((c) => c.site), ['0x00578888', '0x00579000']);
  assert.equal(r.callersTotal, 3);
  const md = renderMarkdown(p);
  assert.match(md, /callers \(3\), with the decomp lines that call this function in each; the first 2 are listed:/);
  assert.match(md, /1 more callers are not listed here/);
  assert.doesNotMatch(md, /call site 0x00579100/);
  await assert.rejects(system({ image: 'pc-v10', roots: ['0x00587240'], maxCallers: -1, write: false }), /maxCallers is -1/);
});

test('system: a function behind a prologue is a slot row with its prologue length, and its body is read', async () => {
  const { system, renderMarkdown } = await import('../src/system.js');
  const p = await system({
    image: 'pc-v10', roots: ['0x005873e0'], depth: 1, write: false, mentions: async () => new Map(),
    disasm: () => '-- block 0x00588466\n  588466: ret\n',
  });
  const r = p.items[0];
  assert.equal(r.kind, 'slot behind prologue');
  assert.equal(r.slot.prologue, 6);
  assert.equal(r.callers.length, 0);
  assert.equal(p.totals.prologueSlots, 1);
  const body = p.items.find((i) => i.va === '0x00588466');
  assert.equal(body.kind, 'slot body');
  assert.match(renderMarkdown(p), /Behind a 6-byte prologue/);
});
