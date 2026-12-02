/**
 * Security scanning — extracted verbatim (rules, labels, limits) from the original
 * client scanner (src/lib/zipSecurity.ts), the server scanner (api/upload-zip.js)
 * and the issue explanations shown in the original admin security reports.
 */
import type { Issue, ProcessedFile } from '../types/index.js';

export const BLOCKED_EXTENSIONS = ['.exe','.dll','.bat','.cmd','.sh','.bash','.php','.jsp','.asp','.aspx','.py','.rb','.pl','.cgi','.com','.scr','.msi','.jar','.war','.swf','.ps1','.vbs'];
export const SERVER_BLOCKED_EXTENSIONS = ['.exe','.dll','.bat','.cmd','.sh','.bash','.php','.php5','.jsp','.asp','.aspx','.py','.rb','.pl','.cgi','.com','.scr','.msi','.jar','.war','.swf','.ps1','.vbs'];

export const LIMITS = {
  MAX_ZIP_SIZE: 10 * 1024 * 1024,
  MAX_FILES: 200,
  MAX_SINGLE_FILE: 2 * 1024 * 1024,
  MAX_TOTAL_SIZE: 15 * 1024 * 1024,
  MAX_COMPRESSION_RATIO: 120,
} as const;

const TEXT_CHECKS: [RegExp, string][] = [
  [/eval\s*\(/g, 'استفاده از eval()'],
  [/document\.cookie/g, 'دسترسی به document.cookie'],
  [/(window\.)?top\.location|parent\.location/g, 'تلاش برای تغییر صفحه والد'],
  [/<iframe[^>]+src\s*=\s*["']https?:/gi, 'iframe خارجی'],
  [/javascript\s*:/gi, 'پروتکل javascript:'],
  [/\.innerHTML\s*=/g, 'استفاده از innerHTML'],
  [/atob\s*\(\s*["'][A-Za-z0-9+/=]{200,}/g, 'Base64 طولانی مشکوک'],
];

/** Scan one text file. Every finding carries file, rule, count, line, snippet, source and matched text. */
export function scanTextContent(path: string, content: string): Issue[] {
  const warnings: Issue[] = [];
  for (const [re, label] of TEXT_CHECKS) {
    const matches = [...content.matchAll(re)];
    if (!matches.length) continue;
    const first = matches[0];
    const idx = first.index || 0;
    const line = content.slice(0, idx).split('\n').length;
    const snippet = (content.split('\n')[line - 1] || first[0]).trim().slice(0, 180);
    warnings.push({ file: path, rule: label, level: 'warning', count: matches.length, line, snippet, source: `${path}:${line}`, matched: first[0].slice(0, 80) });
  }
  return warnings;
}

/** Server-side extra rule: executable reference inside HTML (from api/upload-zip.js). */
export function scanExecutableReference(path: string, content: string): Issue[] {
  if (!path.endsWith('.html')) return [];
  const m = content.match(/\.exe|\.php|powershell|cmd\.exe/i);
  if (!m) return [];
  const idx = m.index || 0;
  const line = content.slice(0, idx).split('\n').length;
  const snippet = (content.split('\n')[line - 1] || m[0]).trim().slice(0, 180);
  return [{ file: path, rule: 'ارجاع مشکوک به فایل اجرایی در HTML', count: 1, level: 'warning', line, snippet, source: `${path}:${line}`, matched: m[0] }];
}

export function isPathTraversal(p: string): boolean {
  return !p || p.includes('\\') || p.startsWith('/') || /^[a-zA-Z]:/.test(p) || p.split('/').includes('..') || p.includes('\0') || p.startsWith('../');
}

export interface FileSetValidation {
  threats: Issue[];
  warnings: Issue[];
  totalSize: number;
  hasEntry: boolean;
  /** 'passed' when no warnings/threats, 'warning' when only warnings, 'blocked' when threats exist. */
  status: 'passed' | 'warning' | 'blocked';
}

/** Full server-side validation of an extracted file set (identical rules to api/upload-zip.js). */
export function validateFileSet(files: Pick<ProcessedFile, 'file_path' | 'size_bytes' | 'content_text' | 'is_entry'>[]): FileSetValidation {
  const threats: Issue[] = [];
  const warnings: Issue[] = [];
  if (files.length > LIMITS.MAX_FILES) threats.push({ file: 'ZIP', rule: `تعداد فایل‌ها بیش از حد مجاز است (${files.length} > ${LIMITS.MAX_FILES})`, level: 'blocked' });
  let total = 0;
  let hasEntry = false;
  for (const f of files) {
    const p = (f.file_path || '').toString();
    if (isPathTraversal(p)) threats.push({ file: p, rule: 'مسیر ناامن / Zip-Slip (Path Traversal) شناسایی شد', level: 'blocked' });
    const lower = p.toLowerCase();
    const ext = lower.slice(lower.lastIndexOf('.'));
    if (SERVER_BLOCKED_EXTENSIONS.includes(ext)) threats.push({ file: p, rule: `پسوند اجرایی مسدود: ${ext}`, level: 'blocked' });
    if (p.split('/').some((seg) => seg.startsWith('.') && seg !== '.well-known')) warnings.push({ file: p, rule: 'فایل/پوشه مخفی (Hidden) در ZIP', level: 'warning' });
    const size = Number(f.size_bytes || 0);
    total += size;
    if (size > LIMITS.MAX_SINGLE_FILE) threats.push({ file: p, rule: `حجم فایل بیش از ۲ مگابایت است (${size} bytes)`, level: 'blocked' });
    if (f.is_entry) hasEntry = true;
    if (typeof f.content_text === 'string' && f.content_text) {
      warnings.push(...scanTextContent(p, f.content_text));
      warnings.push(...scanExecutableReference(p, f.content_text));
    }
  }
  if (total > LIMITS.MAX_TOTAL_SIZE) threats.push({ file: 'ZIP', rule: 'حجم کل استخراج‌شده بیش از ۱۵ مگابایت است', level: 'blocked' });
  if (!hasEntry) threats.push({ file: 'ZIP', rule: 'فایل ورودی index.html یافت نشد — پیش‌نمایش ممکن نیست', level: 'blocked' });
  return { threats, warnings, totalSize: total, hasEntry, status: threats.length ? 'blocked' : warnings.length ? 'warning' : 'passed' };
}

/** Parse the JSON-stringified issue lists stored on a SecurityScan row. */
export function parseIssues(raw?: string): Issue[] {
  try {
    const v = JSON.parse(raw || '[]');
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

/** Human explanation + remediation for every rule (texts from the original admin reports). */
export function explainIssue(rule = ''): { cause: string; fix: string } {
  if (rule.includes('eval')) return { cause: 'تابع eval() رشته متنی را مثل کد جاوااسکریپت اجرا می‌کند؛ اگر داده ورودی آلوده باشد، کد دلخواه فقط داخل سندباکس اجرا می‌شود اما می‌تواند رفتار پیش‌نمایش را تغییر دهد.', fix: 'eval() را حذف کنید؛ برای داده از JSON.parse و برای منطق شرطی از توابع مشخص استفاده کنید.' };
  if (rule.includes('cookie')) return { cause: 'کد محصول تلاش می‌کند به document.cookie دسترسی پیدا کند. به‌دلیل مبدأ Opaque سندباکس، کوکی سایت اصلی در دسترس نیست، اما خود محصول ممکن است داده نشست خودش را بخواند یا بنویسد.', fix: 'اگر محصول به کوکی نیاز ندارد این دسترسی را حذف کنید؛ داده‌های نمایشی را در متغیر یا JSON داخلی نگه دارید.' };
  if (rule.includes('والد') || rule.includes('Top Navigation') || rule.includes('top')) return { cause: 'کد تلاش می‌کند صفحه والد یا پنجره اصلی را به آدرس دیگری ببرد. این کار در iframe سندباکس‌شده بدون allow-top-navigation توسط مرورگر متوقف می‌شود.', fix: 'ناوبری را فقط داخل خود محصول انجام دهید و از window.top / window.parent برای تغییر آدرس استفاده نکنید.' };
  if (rule.includes('iframe')) return { cause: 'داخل محصول یک iframe با منبع خارجی (http/https) قرار گرفته است؛ محتوای آن منبع کنترل شما نیست و ممکن است تبلیغ، رهگیری یا محتوای نامرتبط نمایش دهد.', fix: 'منبع iframe را بررسی و فقط دامنه‌های مورداعتماد را نگه دارید، یا آن بخش را از محصول حذف کنید.' };
  if (rule.includes('javascript:')) return { cause: 'در لینک یا رویداد از پروتکل javascript: استفاده شده است؛ با کلیک کاربر کد اجرا می‌شود و نقطه ورود رایجی برای XSS است.', fix: 'به‌جای href با javascript: از دکمه و addEventListener استفاده کنید.' };
  if (rule.includes('Base64')) return { cause: 'یک رشته Base64 بسیار طولانی پیدا شد که می‌تواند کد یا داده پنهان‌شده باشد و بازبینی دستی محصول را سخت می‌کند.', fix: 'رشته را دیکد و بررسی کنید؛ اگر داده تصویری/فونت است آن را به‌صورت فایل جدا داخل ZIP قرار دهید.' };
  if (rule.includes('innerHTML')) return { cause: 'مقداردهی مستقیم به innerHTML اگر با داده کاربر ترکیب شود، امکان تزریق HTML/اسکریپت (XSS) ایجاد می‌کند. اجرا فقط داخل سندباکس ایزوله رخ می‌دهد.', fix: 'برای متن از textContent استفاده کنید و فقط در صورت نیاز، HTML را قبل از درج پاک‌سازی (Sanitize) کنید.' };
  if (rule.includes('اجرایی')) return { cause: 'مورد پیدا‌شده یا پسوند فایل اجرایی/سمت‌سرور است (مثل exe/php/sh) یا داخل HTML به چنین فایلی ارجاع داده شده است. این فایل‌ها در پیش‌نمایش فرانت‌اند کاربردی ندارند و ریسک بالایی دارند.', fix: 'فایل اجرایی را از ZIP حذف کنید؛ محصول نهایی فقط باید شامل فایل‌های استاتیک فرانت‌اند باشد.' };
  if (rule.includes('Zip-Slip') || rule.includes('مسیر')) return { cause: 'مسیر یک فایل داخل ZIP با ../ یا مسیر مطلق می‌خواهد از پوشه محصول خارج شود و روی مسیر دیگری بنویسد (Path Traversal).', fix: 'ZIP را دوباره با مسیرهای نسبی ساده بسازید؛ هیچ فایلی نباید با ../ یا / شروع شود.' };
  if (rule.includes('مخفی')) return { cause: 'فایل یا پوشه‌ای با نام شروع‌شونده با نقطه (مثل .htaccess) داخل ZIP است؛ این فایل‌ها ممکن است تنظیمات سرور یا فایل‌های حساس پیکربندی باشند.', fix: 'فایل‌های مخفی غیرضروری مثل .htaccess و .env را پیش از آپلود از ZIP حذف کنید.' };
  if (rule.includes('حجم') || rule.includes('تعداد فایل')) return { cause: 'یکی از سقف‌های حفاظتی رد شده است (حجم هر فایل ۲MB، حجم کل ۱۵MB یا حداکثر ۲۰۰ فایل) تا از اتمام منابع سرور جلوگیری شود.', fix: 'تصاویر را فشرده و فایل‌های بلااستفاده را حذف کنید، سپس ZIP را دوباره بسازید.' };
  if (rule.includes('فشرده‌سازی') || rule.includes('Zip-Bomb')) return { cause: 'نسبت حجم استخراج‌شده به حجم ZIP غیرعادی است؛ الگوی کلاسیک Zip-Bomb برای مصرف شدید حافظه و دیسک.', fix: 'ZIP را با فشرده‌سازی استاندارد و فقط از فایل‌های واقعی محصول دوباره بسازید.' };
  if (rule.includes('index.html')) return { cause: 'فایل ورودی index.html پیدا نشد؛ بدون آن مرورگر نقطه شروعی برای اجرای محصول ندارد و پیش‌نمایش ساخته نمی‌شود.', fix: 'فایل اصلی را به index.html تغییر نام دهید و در ریشه ZIP (یا یک زیرپوشه مشخص) قرار دهید.' };
  return { cause: 'این مورد توسط یکی از قواعد اسکن استاتیک علامت خورده و نیاز به بازبینی دستی دارد؛ جزئیات منبع در همان گزارش آمده است.', fix: 'فایل و خط مشخص‌شده را بازبینی کنید و در صورت غیرضروری بودن، کد یا فایل را پیش از انتشار اصلاح کنید.' };
}
