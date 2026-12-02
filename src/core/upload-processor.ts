/**
 * Upload processing — ZIP / single HTML / MHTML extraction + first-pass security scan.
 * Extracted faithfully from the original browser processor (src/lib/zipSecurity.ts):
 * same limits, blocked extensions, Zip-Slip / Zip-Bomb checks, MHTML part decoding
 * (Base64 + Quoted-Printable), Content-Location/CID reference rewriting and
 * unresolved-reference warnings. Framework-agnostic: input is a Blob-like object
 * with { name, size, arrayBuffer(), text() } — a browser File satisfies this.
 */
import JSZip from 'jszip';
import { BLOCKED_EXTENSIONS, LIMITS, scanTextContent } from './security-scan.js';
import type { Issue, ProcessedFile, UploadProcessResult } from '../types/index.js';

export interface UploadBlob {
  name: string;
  size: number;
  arrayBuffer(): Promise<ArrayBuffer>;
  text(): Promise<string>;
}

export const MIME_BY_EXTENSION: Record<string, string> = { '.html': 'text/html', '.htm': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.mjs': 'text/javascript', '.json': 'application/json', '.txt': 'text/plain', '.md': 'text/plain', '.svg': 'image/svg+xml', '.xml': 'application/xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp', '.ico': 'image/x-icon', '.woff': 'font/woff', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.mp4': 'video/mp4', '.webm': 'video/webm', '.mp3': 'audio/mpeg', '.pdf': 'application/pdf' };
export const TEXT_EXTENSIONS = ['.html', '.htm', '.css', '.js', '.mjs', '.json', '.txt', '.md', '.svg', '.xml'];
const EXT_BY_MIME: Record<string, string> = { 'text/html': '.html', 'text/css': '.css', 'text/javascript': '.js', 'application/javascript': '.js', 'application/json': '.json', 'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif', 'image/webp': '.webp', 'image/svg+xml': '.svg', 'image/x-icon': '.ico', 'font/woff': '.woff', 'font/woff2': '.woff2', 'text/plain': '.txt', 'application/xml': '.xml' };

export function extensionOf(p: string): string {
  const i = p.lastIndexOf('.');
  return i >= 0 ? p.slice(i).toLowerCase() : '';
}
function toBase64(u: Uint8Array): string {
  let s = '';
  const CH = 0x8000;
  for (let i = 0; i < u.length; i += CH) s += String.fromCharCode.apply(null, Array.from(u.subarray(i, i + CH)));
  // btoa exists in browsers and Node >= 16
  return (globalThis as any).btoa ? (globalThis as any).btoa(s) : Buffer.from(u).toString('base64');
}
function byteLengthOf(s: string): number {
  return new TextEncoder().encode(s).length;
}
export function sanitizeRelativePath(raw: string, fallback: string): string {
  let p = (raw || '').trim();
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(p) || p.startsWith('//')) p = new URL(p.startsWith('//') ? 'https:' + p : p).pathname;
    p = decodeURIComponent(p.split(/[?#]/)[0]);
  } catch { /* keep raw */ }
  p = p.replace(/\\/g, '/').split('/').filter((seg) => seg && seg !== '.' && seg !== '..').join('/');
  return p || fallback;
}
function unresolvedRefs(path: string, html: string, available: Set<string>, warnings: Issue[]): void {
  const refs = [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1].trim()).filter((u) => u && !/^(https?:)?\/\//i.test(u) && !/^(data:|blob:|#|mailto:|tel:|javascript:|cid:)/i.test(u));
  const missing = refs.filter((u) => {
    const clean = sanitizeRelativePath(u, u);
    return !available.has(clean) && !available.has(clean.split('/').pop() || '');
  });
  if (missing.length) warnings.push({ file: path, rule: `ارجاع به ${missing.length} فایل همراه‌نشده (${missing.slice(0, 3).join(' , ')}) — این بخش‌ها در پیش‌نمایش بارگذاری نمی‌شوند؛ برای نمایش کامل، نسخه ZIP شامل همه فایل‌ها را آپلود کنید`, level: 'warning', count: missing.length, source: path });
}
function decodeQuotedPrintable(input: string): Uint8Array {
  const clean = input.replace(/=\r\n/g, '').replace(/=\n/g, '');
  const bytes: number[] = [];
  const enc = new TextEncoder();
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(clean.slice(i + 1, i + 3))) { bytes.push(parseInt(clean.slice(i + 1, i + 3), 16)); i += 2; }
    else bytes.push(...enc.encode(clean[i]));
  }
  return new Uint8Array(bytes);
}
function decodeBody(body: string, encoding: string): Uint8Array {
  const e = (encoding || '').toLowerCase();
  if (e.includes('base64')) {
    const clean = body.replace(/[^A-Za-z0-9+/=]/g, '');
    if (!clean) return new Uint8Array();
    const bin = (globalThis as any).atob ? (globalThis as any).atob(clean) : Buffer.from(clean, 'base64').toString('binary');
    return Uint8Array.from(bin, (c: string) => c.charCodeAt(0));
  }
  if (e.includes('quoted-printable')) return decodeQuotedPrintable(body);
  return new TextEncoder().encode(body);
}

/** Process a ZIP archive exactly like the original: limits, traversal, blocked exts, hidden files, ratio check. */
export async function processZip(file: UploadBlob): Promise<UploadProcessResult> {
  if (!file.name.toLowerCase().endsWith('.zip')) throw new Error('فقط فایل ZIP مجاز است');
  if (file.size > LIMITS.MAX_ZIP_SIZE) throw new Error(`حجم ZIP نباید بیش از ${LIMITS.MAX_ZIP_SIZE / 1024 / 1024} مگابایت باشد (حجم فعلی: ${(file.size / 1024 / 1024).toFixed(2)}MB)`);
  const zip = await JSZip.loadAsync(await file.arrayBuffer());
  const entries = Object.values(zip.files).filter((e) => !e.dir);
  const threats: Issue[] = [], warnings: Issue[] = [], files: ProcessedFile[] = [];
  let total = 0;
  if (entries.length > LIMITS.MAX_FILES) threats.push({ file: 'ZIP', rule: `تعداد فایل‌ها بیش از حد مجاز (${entries.length} > ${LIMITS.MAX_FILES})`, level: 'blocked' });
  for (const entry of entries) {
    const raw = entry.name;
    const path = raw.replace(/\\/g, '/');
    if (path.split('/').includes('..') || path.startsWith('/') || /^[a-zA-Z]:/.test(path)) { threats.push({ file: raw, rule: 'Zip-Slip / Path Traversal — مسیر خارج از پوشه محصول', level: 'blocked' }); continue; }
    if (path.startsWith('__MACOSX') || path.split('/').includes('.DS_Store')) continue;
    const ext = extensionOf(path);
    if (BLOCKED_EXTENSIONS.includes(ext)) { threats.push({ file: path, rule: `پسوند اجرایی مسدود: ${ext}`, level: 'blocked' }); continue; }
    if (path.split('/').some((s) => s.startsWith('.') && s.length > 1)) warnings.push({ file: path, rule: 'فایل یا پوشه مخفی', level: 'warning' });
    const u8 = await entry.async('uint8array');
    total += u8.length;
    if (u8.length > LIMITS.MAX_SINGLE_FILE) threats.push({ file: path, rule: `حجم فایل بیش از ۲MB است (${(u8.length / 1024).toFixed(0)}KB)`, level: 'blocked' });
    const mime = MIME_BY_EXTENSION[ext] || 'application/octet-stream';
    const isText = TEXT_EXTENSIONS.includes(ext);
    let content_text: string | null = null, content_base64: string | null = null;
    if (isText) { content_text = new TextDecoder('utf-8').decode(u8); warnings.push(...scanTextContent(path, content_text)); }
    else content_base64 = toBase64(u8);
    files.push({ file_path: path, mime_type: mime, size_bytes: u8.length, content_text, content_base64, is_entry: path.toLowerCase().endsWith('index.html') });
  }
  if (total > LIMITS.MAX_TOTAL_SIZE) threats.push({ file: 'ZIP', rule: 'حجم کل استخراج‌شده بیش از ۱۵MB (Zip-Bomb Protection)', level: 'blocked' });
  if (file.size > 0 && total / file.size > LIMITS.MAX_COMPRESSION_RATIO) threats.push({ file: 'ZIP', rule: `نسبت فشرده‌سازی مشکوک به Zip-Bomb (${(total / file.size).toFixed(0)}x)`, level: 'blocked' });
  if (!files.some((f) => f.is_entry)) threats.push({ file: 'ZIP', rule: 'فایل index.html در ریشه یا زیرپوشه یافت نشد', level: 'blocked' });
  return { files, threats, warnings, totalSize: total, compressedSize: file.size, fileCount: files.length };
}

/** Process a single .html/.htm file (structure validation + scan + unresolved-ref warnings). */
export async function processHtmlFile(file: UploadBlob): Promise<UploadProcessResult> {
  const threats: Issue[] = [], warnings: Issue[] = [];
  const content = await file.text();
  const size = byteLengthOf(content);
  const base = file.name.split(/[\\/]/).pop() || 'index.html';
  const path = base;
  if (file.size > LIMITS.MAX_SINGLE_FILE) threats.push({ file: path, rule: `حجم فایل HTML بیش از ۲MB است (${(file.size / 1024).toFixed(0)}KB)`, level: 'blocked', source: path });
  if (!content.trim()) threats.push({ file: path, rule: 'فایل HTML خالی است', level: 'blocked', source: path });
  else if (!/<(!doctype\s+html|html|head|body)[\s>]/i.test(content)) threats.push({ file: path, rule: 'ساختار معتبر HTML یافت نشد (تگ html/head/body یا DOCTYPE وجود ندارد) — فایل مناسب انتشار نیست', level: 'blocked', source: path });
  if (content.trim() && !/<\/html\s*>/i.test(content)) warnings.push({ file: path, rule: 'تگ پایانی </html> یافت نشد؛ فایل ممکن است ناقص ذخیره شده باشد', level: 'warning', source: path });
  if (content) warnings.push(...scanTextContent(path, content));
  const files: ProcessedFile[] = [{ file_path: path, mime_type: 'text/html', size_bytes: size, content_text: content, content_base64: null, is_entry: true }];
  if (content) unresolvedRefs(path, content, new Set([path]), warnings);
  return { files, threats, warnings, totalSize: size, compressedSize: file.size, fileCount: files.length };
}

/** Process a .mhtml/.mht web archive: multipart split, per-part decode, reference rewriting. */
export async function processMhtmlFile(file: UploadBlob): Promise<UploadProcessResult> {
  const threats: Issue[] = [], warnings: Issue[] = [], files: ProcessedFile[] = [];
  const raw = await file.text();
  const bm = raw.match(/boundary=(?:"([^"]+)"|([^;\r\n]+))/i);
  const boundary = (bm?.[1] || bm?.[2] || '').trim();
  if (!boundary) { threats.push({ file: file.name, rule: 'مرز multipart (boundary) در MHTML یافت نشد — فایل ناقص یا نامعتبر است و مناسب انتشار نیست', level: 'blocked', source: file.name }); return { files, threats, warnings, totalSize: 0, compressedSize: file.size, fileCount: 0 }; }
  const meta: { loc: string; cid: string; file_path: string }[] = [];
  const used = new Set<string>();
  let entrySeen = false, total = 0;
  const segments = raw.split('--' + boundary);
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    if (!seg || seg.trim() === '--' || seg.trim() === '') continue;
    const sep = seg.match(/\r\n\r\n|\n\n/);
    if (!sep || sep.index === undefined) continue;
    const head = seg.slice(0, sep.index);
    const body = seg.slice(sep.index + sep[0].length).replace(/(\r\n|\n)--\s$/, '');
    const headers: Record<string, string> = {};
    head.split(/\r?\n/).forEach((line) => { const c = line.indexOf(':'); if (c > 0) headers[line.slice(0, c).trim().toLowerCase()] = line.slice(c + 1).trim(); });
    const mimeType = (headers['content-type'] || 'application/octet-stream').split(';')[0].trim().toLowerCase();
    const loc = headers['content-location'] || '';
    const nameParam = (headers['content-type'] || '').match(/name="?([^";]+)"?/i)?.[1] || '';
    const cid = (headers['content-id'] || '').replace(/[<>]/g, '').trim();
    const encoding = headers['content-transfer-encoding'] || '';
    let bytes: Uint8Array;
    try { bytes = decodeBody(body, encoding); } catch { threats.push({ file: loc || `part-${idx}`, rule: 'یک بخش MHTML قابل رمزگشایی نیست (Base64/Quoted-Printable خراب)', level: 'blocked', source: loc || file.name }); continue; }
    if (!bytes.length) continue;
    total += bytes.length;
    const isEntry = mimeType === 'text/html' && !entrySeen;
    if (isEntry) entrySeen = true;
    const fallback = isEntry ? 'index.html' : `assets/part-${idx}${EXT_BY_MIME[mimeType] || '.bin'}`;
    let path = isEntry ? 'index.html' : sanitizeRelativePath(loc || nameParam, fallback);
    if (used.has(path)) { const dot = path.lastIndexOf('.'); path = dot > 0 ? `${path.slice(0, dot)}-${idx}${path.slice(dot)}` : `${path}-${idx}`; }
    used.add(path);
    const ext = extensionOf(path);
    if (BLOCKED_EXTENSIONS.includes(ext)) { threats.push({ file: path, rule: `پسوند اجرایی مسدود در بخش MHTML: ${ext}`, level: 'blocked', source: path }); continue; }
    if (bytes.length > LIMITS.MAX_SINGLE_FILE) threats.push({ file: path, rule: `حجم یک بخش MHTML بیش از ۲MB است (${(bytes.length / 1024).toFixed(0)}KB)`, level: 'blocked', source: path });
    const isText = TEXT_EXTENSIONS.includes(ext) || mimeType.startsWith('text/') || mimeType === 'application/json';
    let content_text: string | null = null, content_base64: string | null = null;
    if (isText) { content_text = new TextDecoder('utf-8').decode(bytes); warnings.push(...scanTextContent(path, content_text)); }
    else content_base64 = toBase64(bytes);
    files.push({ file_path: path, mime_type: mimeType, size_bytes: bytes.length, content_text, content_base64, is_entry: isEntry });
    meta.push({ loc, cid, file_path: path });
  }
  if (!entrySeen) threats.push({ file: file.name, rule: 'بخش text/html (صفحه اصلی) در MHTML یافت نشد — فایل مناسب انتشار نیست', level: 'blocked', source: file.name });
  if (total > LIMITS.MAX_TOTAL_SIZE) threats.push({ file: file.name, rule: 'حجم کل بخش‌های MHTML بیش از ۱۵MB است', level: 'blocked', source: file.name });
  const entry = files.find((f) => f.is_entry);
  if (entry?.content_text) {
    let html = entry.content_text;
    meta.filter((m) => m.file_path !== entry.file_path).forEach((m) => { if (m.loc) html = html.split(m.loc).join(m.file_path); if (m.cid) html = html.split(`cid:${m.cid}`).join(m.file_path); });
    entry.content_text = html;
    entry.size_bytes = byteLengthOf(html);
    unresolvedRefs(entry.file_path, html, new Set(files.map((f) => f.file_path)), warnings);
  }
  if (entrySeen && files.length === 1) warnings.push({ file: entry?.file_path || 'index.html', rule: 'این MHTML فقط شامل صفحه HTML است و هیچ منبع داخلی (عکس/CSS) ندارد؛ ارجاع‌های خارجی ممکن است در پیش‌نمایش بارگذاری نشوند', level: 'warning', source: entry?.file_path || 'index.html' });
  return { files, threats, warnings, totalSize: total, compressedSize: file.size, fileCount: files.length };
}

/** Single entry point used by the original UI: dispatch by extension (.zip / .html / .htm / .mhtml / .mht). */
export async function processUploadFile(file: UploadBlob): Promise<UploadProcessResult> {
  const name = file.name.toLowerCase();
  if (name.endsWith('.zip')) return processZip(file);
  if (name.endsWith('.html') || name.endsWith('.htm')) return processHtmlFile(file);
  if (name.endsWith('.mhtml') || name.endsWith('.mht')) return processMhtmlFile(file);
  throw new Error('فقط فایل ZIP، HTML یا MHTML (.mhtml/.mht) قابل دریافت است');
}
