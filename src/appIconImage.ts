import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import sharp from 'sharp';
import { SaxesParser } from 'saxes';

export const MAX_APP_ICON_BYTES = 1024 * 1024;
const MAX_PIXELS = 4_000_000;
const WORKER_ARG = '--app-icon-image-worker';
type ImageCode = 'image_too_large' | 'image_unsupported' | 'image_invalid' | 'image_timeout';
const MESSAGES: Record<ImageCode, string> = {
  image_too_large: 'The icon exceeds the image size limit.',
  image_unsupported: 'The icon format or SVG features are not supported. Use a simple SVG, PNG, JPEG, WebP, GIF or ICO image.',
  image_invalid: 'The response could not be decoded as a valid icon image.',
  image_timeout: 'The icon took too long to process.',
};
export class AppIconImageError extends Error {
  constructor(public readonly code: ImageCode) { super(MESSAGES[code]); this.name = 'AppIconImageError'; }
}
function fail(code: ImageCode): never { throw new AppIconImageError(code); }
const PNG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

// Reconstruct a small, static SVG vocabulary before passing it to a native
// decoder. No scripts, use/image recursion, filters, external references, CSS
// imports, XML entities or XInclude reach librsvg. Unknown metadata attributes
// are omitted, never interpreted. Output is always raster WebP, never this XML.
function staticSvg(input: Buffer): Buffer {
  if (input.length > 256 * 1024) fail('image_too_large');
  const xml = new TextDecoder('utf-8', { fatal: true }).decode(input);
  const tags = new Set(['svg', 'g', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
    'defs', 'linearGradient', 'radialGradient', 'stop', 'clipPath', 'title', 'desc']);
  const attrs = new Set(['id', 'viewBox', 'width', 'height', 'x', 'y', 'x1', 'x2', 'y1', 'y2', 'cx', 'cy',
    'r', 'rx', 'ry', 'd', 'points', 'fill', 'fill-rule', 'fill-opacity', 'stroke', 'stroke-width',
    'stroke-linecap', 'stroke-linejoin', 'stroke-miterlimit', 'stroke-dasharray', 'stroke-dashoffset',
    'stroke-opacity', 'opacity', 'transform', 'preserveAspectRatio', 'clip-path', 'clip-rule',
    'gradientUnits', 'gradientTransform', 'spreadMethod', 'offset', 'stop-color', 'stop-opacity', 'fx', 'fy', 'fr']);
  const css = new Set(['fill', 'fill-rule', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-linecap',
    'stroke-linejoin', 'stroke-miterlimit', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-opacity',
    'opacity', 'clip-path', 'clip-rule', 'stop-color', 'stop-opacity']);
  const numeric = new Set(['viewBox', 'width', 'height', 'x', 'y', 'x1', 'x2', 'y1', 'y2', 'cx', 'cy', 'r',
    'rx', 'ry', 'd', 'points', 'transform', 'gradientTransform', 'fx', 'fy', 'fr']);
  const escape = (s: string) => s.replace(/[&"<>]/g, c => ({ '&': '&amp;', '"': '&quot;', '<': '&lt;', '>': '&gt;' })[c]!);
  let count = 0, depth = 0, values = 0;
  const output: string[] = [];
  const parser = new SaxesParser({ xmlns: true });
  parser.on('error', () => fail('image_invalid'));
  parser.on('doctype', () => fail('image_unsupported'));
  parser.on('processinginstruction', () => fail('image_unsupported'));
  parser.on('opentag', tag => {
    if (++count > 1024 || ++depth > 32) fail('image_too_large');
    if ((tag.uri && tag.uri !== 'http://www.w3.org/2000/svg') || !tags.has(tag.local) || (count === 1 && tag.local !== 'svg')) fail('image_unsupported');
    const collected = new Map<string, string>();
    for (const a of Object.values(tag.attributes)) {
      if (a.uri || a.prefix) continue;
      if (a.local === 'style') {
        for (const part of a.value.split(';').filter(x => x.trim())) {
          const m = /^\s*([a-z-]+)\s*:\s*([^;]+?)\s*$/.exec(part);
          if (!m || !css.has(m[1])) fail('image_unsupported');
          collected.set(m[1], m[2]);
        }
      } else if (attrs.has(a.local)) collected.set(a.local, a.value);
    }
    const parts: string[] = [];
    for (const [name, value] of collected) {
      values += value.length;
      if (values > 128 * 1024 || value.length > 64 * 1024) fail('image_too_large');
      if (/[\\@<>{}]/.test(value)) fail('image_unsupported');
      // Only a direct fragment reference is accepted, never a URL scheme,
      // encoded reference, external document, CSS escape or nested function.
      if (/url\s*\(/i.test(value) && !/^url\(\s*['"]?#[A-Za-z_][\w.-]*['"]?\s*\)$/i.test(value)) fail('image_unsupported');
      if (numeric.has(name)) {
        for (const number of value.match(/[-+]?(?:\d*\.\d+|\d+\.?\d*)(?:[eE][-+]?\d+)?/g) || []) {
          if (!Number.isFinite(Number(number)) || Math.abs(Number(number)) > 1_000_000) fail('image_too_large');
        }
      }
      parts.push(`${name}="${escape(value)}"`);
    }
    output.push(`<${tag.local}${count === 1 ? ' xmlns="http://www.w3.org/2000/svg"' : ''}${parts.length ? ' ' + parts.join(' ') : ''}>`);
  });
  parser.on('closetag', tag => { output.push(`</${tag.local}>`); depth--; });
  // Descriptive text is not needed in a decorative icon. No text node reaches
  // the renderer (which also avoids font/file lookup through SVG text content).
  parser.write(xml).close();
  if (!count || depth) fail('image_invalid');
  return Buffer.from(output.join(''));
}

type Bitmap = { input: Buffer; raw?: { width: number; height: number; channels: 4 } };
function icoBitmap(input: Buffer): Bitmap {
  if (input.length < 6 || input.readUInt16LE(0) !== 0 || input.readUInt16LE(2) !== 1) fail('image_invalid');
  const n = input.readUInt16LE(4);
  if (!n || n > 64 || input.length < 6 + 16 * n) fail('image_invalid');
  const entries = Array.from({ length: n }, (_, i) => {
    const at = 6 + 16 * i;
    const size = input.readUInt32LE(at + 8), offset = input.readUInt32LE(at + 12);
    if (!size || offset < 6 + 16 * n || offset + size > input.length) fail('image_invalid');
    return { width: input[at] || 256, height: input[at + 1] || 256, data: input.subarray(offset, offset + size) };
  }).sort((a, b) => b.width * b.height - a.width * a.height);
  for (const entry of entries) {
    const b = entry.data;
    if (b.subarray(0, 8).equals(PNG)) {
      if (b.length < 24 || b.readUInt32BE(16) !== entry.width || b.readUInt32BE(20) !== entry.height) continue;
      return { input: b };
    }
    // Windows ICO DIB: bounded uncompressed 1/4/8/24/32bpp plus AND mask.
    if (b.length < 40 || b.readUInt32LE(0) !== 40) continue;
    const w = b.readInt32LE(4), doubledH = b.readInt32LE(8), h = doubledH / 2, bits = b.readUInt16LE(14);
    if (w !== entry.width || h !== entry.height || b.readUInt16LE(12) !== 1 || b.readUInt32LE(16) !== 0 || ![1, 4, 8, 24, 32].includes(bits)) continue;
    const colors = bits <= 8 ? (b.readUInt32LE(32) || (1 << bits)) : 0;
    if (colors > (1 << bits)) continue;
    const stride = Math.ceil(w * bits / 32) * 4, maskStride = Math.ceil(w / 32) * 4;
    const start = 40 + colors * 4, mask = start + stride * h;
    if (mask > b.length || (bits !== 32 && mask + maskStride * h > b.length)) continue;
    const hasMask = mask + maskStride * h <= b.length;
    const rgba = Buffer.alloc(w * h * 4);
    let alphaUsed = false;
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const row = start + (h - 1 - y) * stride, o = (y * w + x) * 4;
      let pixel: number;
      if (bits <= 8) {
        const byte = b[row + Math.floor(x * bits / 8)];
        const index = (byte >> (8 - bits - (x * bits % 8))) & ((1 << bits) - 1);
        if (index >= colors) fail('image_invalid');
        pixel = 40 + index * 4;
      } else pixel = row + x * (bits / 8);
      rgba[o] = b[pixel + 2]; rgba[o + 1] = b[pixel + 1]; rgba[o + 2] = b[pixel];
      rgba[o + 3] = bits === 32 ? b[pixel + 3] : 255;
      if (rgba[o + 3]) alphaUsed = true;
    }
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const alpha = (y * w + x) * 4 + 3;
      if (bits === 32 && !alphaUsed) rgba[alpha] = 255;
      if (hasMask && (b[mask + (h - 1 - y) * maskStride + Math.floor(x / 8)] & (0x80 >> (x % 8)))) rgba[alpha] = 0;
    }
    return { input: rgba, raw: { width: w, height: h, channels: 4 } };
  }
  return fail('image_unsupported');
}

async function decode(input: Buffer, contentType = ''): Promise<Buffer> {
  if (!input.length) fail('image_invalid');
  if (input.length > MAX_APP_ICON_BYTES) fail('image_too_large');
  const mime = contentType.split(';', 1)[0].trim().toLowerCase();
  if (mime && !/^image\//.test(mime) && !['application/octet-stream', 'binary/octet-stream'].includes(mime)) fail('image_unsupported');
  let bitmap: Bitmap = { input };
  if (input.subarray(0, 4).equals(Buffer.from([0, 0, 1, 0]))) bitmap = icoBitmap(input);
  else if (/^\s*(?:<\?xml\b|<!--|<svg\b)/i.test(input.subarray(0, 1024).toString('utf8').replace(/^\uFEFF/, ''))) bitmap = { input: staticSvg(input) };
  else if (!(input.subarray(0, 8).equals(PNG) || input.subarray(0, 3).equals(Buffer.from([255, 216, 255])) ||
    /^GIF8[79]a/.test(input.subarray(0, 6).toString('ascii')) || (input.toString('ascii', 0, 4) === 'RIFF' && input.toString('ascii', 8, 12) === 'WEBP'))) fail('image_unsupported');
  const options = { limitInputPixels: MAX_PIXELS, animated: false, pages: 1, failOn: 'error' as const, ...(bitmap.raw ? { raw: bitmap.raw } : {}) };
  const metadata = await sharp(bitmap.input, options).metadata();
  if (!metadata.width || !metadata.height || metadata.width * metadata.height > MAX_PIXELS) fail('image_too_large');
  const output = await sharp(bitmap.input, options).rotate().resize(256, 256, { fit: 'contain', background: '#00000000' })
    .webp({ quality: 90, effort: 2 }).timeout({ seconds: 3 }).toBuffer();
  if (output.length > 256 * 1024) fail('image_too_large');
  return output;
}

/** Decode untrusted image bytes in a disposable process. The hard deadline
 * covers parser/native metadata work as well as rasterization; no credentials
 * or service environment are inherited. A decoder crash cannot kill SSO.
 */
export async function normalizeAppIcon(input: Buffer, contentType?: string): Promise<Buffer> {
  if (!Buffer.isBuffer(input) || !input.length) fail('image_invalid');
  if (input.length > MAX_APP_ICON_BYTES) fail('image_too_large');
  const file = fileURLToPath(import.meta.url);
  const loader = file.endsWith('.ts') ? ['--import', import.meta.resolve('tsx')] : [];
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--max-old-space-size=64', ...loader, file, WORKER_ARG], {
      env: { NODE_ENV: 'production' }, stdio: ['pipe', 'pipe', 'pipe'],
    });
    const chunks: Buffer[] = []; let bytes = 0, done = false;
    const finish = (error?: AppIconImageError, output?: Buffer) => {
      if (done) return; done = true; clearTimeout(timer);
      if (error) { child.kill('SIGKILL'); reject(error); } else resolve(output!);
    };
    const timer = setTimeout(() => finish(new AppIconImageError('image_timeout')), 5000);
    child.on('error', () => finish(new AppIconImageError('image_invalid')));
    child.stdin.on('error', () => {});
    child.stderr.resume(); // Decoder diagnostics may include attacker-controlled XML. Never log them.
    child.stdout.on('data', (part: Buffer) => {
      bytes += part.length;
      if (bytes > 400 * 1024) return finish(new AppIconImageError('image_too_large'));
      chunks.push(part);
    });
    child.on('close', code => {
      if (done) return;
      try {
        const result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (code !== 0 || typeof result.webp !== 'string') {
          const c: ImageCode = Object.hasOwn(MESSAGES, result.error) ? result.error : 'image_invalid';
          return finish(new AppIconImageError(c));
        }
        const output = Buffer.from(result.webp, 'base64');
        if (!output.length || output.length > 256 * 1024 || output.toString('ascii', 8, 12) !== 'WEBP') return finish(new AppIconImageError('image_invalid'));
        finish(undefined, output);
      } catch { finish(new AppIconImageError('image_invalid')); }
    });
    child.stdin.end(JSON.stringify({ image: input.toString('base64'), type: String(contentType || '').slice(0, 200) }));
  });
}

if (process.argv[2] === WORKER_ARG) {
  let size = 0; const chunks: Buffer[] = [];
  process.stdin.on('data', (chunk: Buffer) => {
    size += chunk.length;
    if (size > 1500 * 1024) process.exit(1);
    chunks.push(chunk);
  });
  process.stdin.on('end', async () => {
    try {
      const request = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      const image = await decode(Buffer.from(request.image, 'base64'), request.type);
      process.stdout.write(JSON.stringify({ webp: image.toString('base64') }));
    } catch (e) {
      process.stdout.write(JSON.stringify({ error: e instanceof AppIconImageError ? e.code : 'image_invalid' }));
      process.exitCode = 1;
    }
  });
}
