const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const html = fs.readFileSync(path.join(__dirname, '../qr-sender.html'), 'utf8');
const scripts = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)].map(match => match[1]);
const core = scripts.find(script => script.includes('var QRCore ='));
const ui = scripts.find(script => script.includes('function newDataJob'));
const C = vm.runInNewContext(core + '\nQRCore', { crypto, TextEncoder });
const name = 'example.bin';
const password = 'synthetic integration test';
const bytes = Uint8Array.from({ length: 225 }, (_, i) => (i * 73 + 29) & 255);
const sha = new C.Sha256().update(bytes).digest();
const key = C.makeKey(password, sha, name, 96, '');
const renewed = C.makeKey(password, sha, name, 96, '');
const resumed = C.makeKey(password, sha, name, 96, key.code);
const renamed = C.makeKey(password, sha, 'renamed.bin', 96, key.code);
const resized = C.makeKey(password, sha, name, 120, key.code);
assert.notDeepEqual(key.salt, renewed.salt);
assert.notDeepEqual(key.salt, renamed.salt);
assert.notDeepEqual(key.salt, resized.salt);
assert.deepEqual(key.salt, resumed.salt);
assert.deepEqual(C.buildEData(key, 0, 3, 96, bytes.slice(0, 96)), C.buildEData(resumed, 0, 3, 96, bytes.slice(0, 96)));
assert.throws(() => C.makeKey(password, sha, name, 96, 'invalid'), /32/);

const functionSource = name => ui.match(new RegExp('^function ' + name + '\\([\\s\\S]*?^}', 'm'))[0];
const drawSlots = [];
const tickContext = { st: {}, QZ: 4, dpr: 1, cv: { width: 1920, height: 1080 },
  ctx: { fillRect() {}, fillText() {} }, document: {}, blit: (code, size, x, y) => drawSlots.push([code, x, y]) };
const { dataItem, drawFrame } = vm.runInNewContext(functionSource('dataItem') + '\n' +
  functionSource('drawFrame') + '\n({dataItem,drawFrame})', tickContext);
for (const indices of [null, [0, 3, 5, 12, 28, 35, 61, 65]]) {
  for (const every of [30, 80]) {
    for (const total of [1, 27, 28, 29, 57, 65, 171]) {
      const oldQueue = [-1, -1];
      const parts = indices || Array.from({ length: total }, (_, i) => i);
      for (const i of parts) {
        if (oldQueue.length % every === every - 1) oldQueue.push(-1);
        oldQueue.push(i);
      }
      const items = 2 + parts.length + Math.floor((parts.length + 1) / (every - 1));
      for (const warmItems of [0, 3, 250]) {
        const warm = Array.from({ length: warmItems }, (_, i) => oldQueue[i % oldQueue.length]);
        const actual = Array.from({ length: items + warmItems }, (_, i) => dataItem({ indices, every, warmItems, items }, i));
        assert.deepEqual(actual, warm.concat(oldQueue));
      }
    }
  }
}
const layout = { n: 8, cols: 4, px: 4, x0: 0, y0: 0, pitch: 468, statusH: 20 };
const frame = { codes: [0, 1, 2, 3, 4, 5, 6, 7], label: '', size: 113 };
for (let phase = 0; phase < 3; phase++) drawFrame(frame, layout, phase, 3);
assert.deepEqual(drawSlots.map(slot => slot[0]), [0, 3, 6, 1, 4, 7, 2, 5]);
const phaseSlots = drawSlots.splice(0).sort((a, b) => a[0] - b[0]);
drawFrame(frame, layout, 0, 1);
assert.deepEqual(drawSlots, phaseSlots);

const b64 = value => Buffer.from(value).toString('base64');
const pack = raw => {
  const qr = C.encode(raw, 10, 1, 3);
  return [qr.size, b64(qr.modules), b64(raw)];
};
function build(source, fileName, session) {
  const digest = new C.Sha256().update(source).digest();
  const total = Math.max(1, Math.ceil(source.length / 96));
  const meta = C.buildEMeta(session, total, 96, source.length, digest, fileName, 131);
  const data = Array.from({ length: total }, (_, i) => C.buildEData(session, i, total, 96, source.slice(i * 96, (i + 1) * 96)));
  return { bytes: b64(source), meta: pack(meta), data: data.map(pack) };
}
const empty = new Uint8Array();
const emptyKey = C.makeKey(password, new C.Sha256().update(empty).digest(), 'empty.bin', 96, '');
const end = C.buildCalib(7, 10, 10, 0, 1, 131, true);
const calibrated = Array.from({ length: 7 }, (_, i) => b64(C.buildCalib(7, i, 10, 0, 1, 131)));
console.log(JSON.stringify({ password, v2: build(bytes, name, key), empty: build(empty, 'empty.bin', emptyKey),
  end: b64(end), calibrated }));
