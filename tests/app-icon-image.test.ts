import { test } from 'node:test';
import assert from 'node:assert/strict';
import sharp from 'sharp';
import { normalizeAppIcon, AppIconImageError, MAX_APP_ICON_BYTES } from '../src/appIconImage.js';

const svg = (body: string) => Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg" width="80" height="40" viewBox="0 0 80 40">${body}</svg>`);
function ico(frames: { width: number; height: number; data: Buffer }[]) {
  const header = Buffer.alloc(6 + frames.length * 16); header.writeUInt16LE(1, 2); header.writeUInt16LE(frames.length, 4);
  let offset = header.length;
  frames.forEach((f, i) => {
    const p = 6 + i * 16; header[p] = f.width === 256 ? 0 : f.width; header[p + 1] = f.height === 256 ? 0 : f.height;
    header.writeUInt32LE(f.data.length, p + 8); header.writeUInt32LE(offset, p + 12); offset += f.data.length;
  });
  return Buffer.concat([header, ...frames.map(f => f.data)]);
}
async function rgba(webp: Buffer) { return sharp(webp).ensureAlpha().raw().toBuffer({ resolveWithObject: true }); }
const pixel = (b: Buffer, w: number, x: number, y: number) => [...b.subarray((y * w + x) * 4, (y * w + x) * 4 + 4)];

test('rasterizes static SVG with transparent contain padding and strips metadata', async () => {
  const result = await normalizeAppIcon(svg('<rect width="80" height="40" fill="#1a73e8"/>'), 'image/svg+xml');
  const meta = await sharp(result).metadata(); assert.equal(meta.format, 'webp'); assert.equal(meta.width, 256); assert.equal(meta.height, 256);
  assert.equal(meta.exif, undefined); assert.equal(meta.icc, undefined);
  const { data } = await rgba(result);
  assert.equal(pixel(data, 256, 128, 10)[3], 0); assert.equal(pixel(data, 256, 128, 128)[3], 255);
});

test('nested header SVG, gradients and safe inline styles remain usable', async () => {
  const b = svg('<defs><linearGradient id="g"><stop offset="0" stop-color="red"/><stop offset="1" stop-color="blue"/></linearGradient></defs><rect width="80" height="40" style="fill:url(#g);opacity:0.8"/><svg x="20" y="4" width="32" height="32" viewBox="0 0 24 24"><path fill="white" d="M8 5v14l11-7z"/></svg>');
  const { data } = await rgba(await normalizeAppIcon(b));
  assert.ok(pixel(data, 256, 30, 128)[0] > pixel(data, 256, 30, 128)[2]);
  assert.ok(pixel(data, 256, 220, 128)[2] > pixel(data, 256, 220, 128)[0]);
});

test('PNG-backed ICO chooses the largest frame', async () => {
  const red = await sharp({ create: { width: 16, height: 16, channels: 4, background: 'red' } }).png().toBuffer();
  const blue = await sharp({ create: { width: 256, height: 256, channels: 4, background: 'blue' } }).png().toBuffer();
  const output = await normalizeAppIcon(ico([{ width: 16, height: 16, data: red }, { width: 256, height: 256, data: blue }]), 'image/x-icon');
  const { data } = await rgba(output); assert.ok(pixel(data, 256, 128, 128)[2] > 240);
});

test('32-bit legacy ICO handles zero alpha and the AND transparency mask', async () => {
  const dib = Buffer.alloc(40 + 16 + 8); dib.writeUInt32LE(40); dib.writeInt32LE(2, 4); dib.writeInt32LE(4, 8);
  dib.writeUInt16LE(1, 12); dib.writeUInt16LE(32, 14);
  for (let i = 40; i < 56; i += 4) dib[i + 2] = 255;
  dib[60] = 0x80; // top-left pixel masked off (DIB rows are bottom up).
  const { data } = await rgba(await normalizeAppIcon(ico([{ width: 2, height: 2, data: dib }])));
  assert.equal(pixel(data, 256, 0, 0)[3], 0); assert.ok(pixel(data, 256, 255, 255)[3] >= 250);
});

test('1-bit indexed legacy ICO decodes palette and row order', async () => {
  const dib = Buffer.alloc(40 + 8 + 8 + 8); dib.writeUInt32LE(40); dib.writeInt32LE(2, 4); dib.writeInt32LE(4, 8);
  dib.writeUInt16LE(1, 12); dib.writeUInt16LE(1, 14); dib[42] = 255; dib[44] = 255;
  dib[48] = 0x40; dib[52] = 0x80; // bottom red/blue, top blue/red.
  const { data } = await rgba(await normalizeAppIcon(ico([{ width: 2, height: 2, data: dib }])));
  assert.ok(pixel(data, 256, 0, 0)[2] > 240); assert.ok(pixel(data, 256, 255, 0)[0] > 240);
});

test('rejects oversized response before spawning a decoder', async () => {
  await assert.rejects(normalizeAppIcon(Buffer.alloc(MAX_APP_ICON_BYTES + 1)), (e: unknown) => e instanceof AppIconImageError && e.code === 'image_too_large');
});

test('rejects malformed ICO ranges and compressed/unsupported DIB safely', async () => {
  const b = ico([{ width: 1, height: 1, data: Buffer.alloc(40) }]); b.writeUInt32LE(0xffffffff, 18);
  await assert.rejects(normalizeAppIcon(b), (e: unknown) => e instanceof AppIconImageError && e.code === 'image_invalid');
  await assert.rejects(normalizeAppIcon(ico([{ width: 1, height: 1, data: Buffer.alloc(40) }])), (e: unknown) => e instanceof AppIconImageError && e.code === 'image_unsupported');
});

test('rejects HTML, active SVG, references, DTD and obfuscated external paint', async t => {
  const cases = [
    ['html', Buffer.from('<html><body>Access denied secret marker</body></html>'), 'text/html'],
    ['image reference', svg('<image href="file:///etc/passwd"/>'), ''],
    ['recursion', svg('<defs><g id="a"><use href="#a"/></g></defs><use href="#a"/>'), ''],
    ['script', svg('<script>alert(1)</script>'), ''],
    ['foreignObject', svg('<foreignObject width="10" height="10"/>'), ''],
    ['external paint', svg('<rect width="80" height="40" fill="&#x75;rl(https://example.test/private)"/>'), ''],
    ['CSS import', svg('<style>@import url(https://example.test/private)</style>'), ''],
    ['CSS escape', svg('<rect style="fill:u\\72l(https://example.test/private)"/>'), ''],
    ['DTD', Buffer.from('<!DOCTYPE svg [<!ENTITY x "xx">]><svg xmlns="http://www.w3.org/2000/svg">&x;</svg>'), 'image/svg+xml'],
    ['XInclude', svg('<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" href="file:///etc/passwd"/>'), ''],
  ] as const;
  for (const [name, data, type] of cases) await t.test(name, async () => {
    await assert.rejects(normalizeAppIcon(data, type), (e: unknown) => e instanceof AppIconImageError && !e.message.includes('private') && !e.message.includes('secret marker'));
  });
});

test('rejects excessive SVG depth before native decoding', async () => {
  await assert.rejects(normalizeAppIcon(svg('<g>'.repeat(33) + '</g>'.repeat(33))), (e: unknown) => e instanceof AppIconImageError && e.code === 'image_too_large');
});

test('decode failures are fixed messages, not decoder diagnostics', async () => {
  await assert.rejects(normalizeAppIcon(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><secret-token')), (e: unknown) => e instanceof AppIconImageError && !e.message.includes('secret-token'));
});
