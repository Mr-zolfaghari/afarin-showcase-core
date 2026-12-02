# NegarAfarin Showcase Core — ماژول Headless نمونه‌کارها و محصولات

هسته عملکردی مستقلِ بخش «نمونه‌کارها و محصولات» استودیو نگارآفرین: **آپلود ZIP/HTML/MHTML، تست‌ها و اسکن‌های امنیتی، و نمایش ایزوله (پیش‌نمایش سندباکسی)** — بدون هیچ وابستگی به ظاهر، CSS، فونت، Layout یا فریم‌ورک رابط کاربری نسخه اصلی.

این پکیج از کد production همان سیستم استخراج شده و تمام منطق‌ها، الگوریتم‌ها، محدودیت‌ها و رفتارهای لبه‌ای (حتی آن‌هایی که مستقیم در UI دیده نمی‌شدند؛ مثل شیم fetch/XHR داخل پیش‌نمایش، بازنویسی Content-Location در MHTML، هش SHA-256 هر فایل و درج دسته‌ای ۲۰تایی) را حفظ می‌کند.

## فهرست قابلیت‌ها (متناظر با نسخه اصلی)

| حوزه | قابلیت‌ها |
|---|---|
| آپلود | ZIP (JSZip)، HTML تکی، MHTML/MHT؛ محدودیت حجم ZIP ‏۱۰MB، هر فایل ۲MB، مجموع ۱۵MB، حداکثر ۲۰۰ فایل، نسبت فشرده‌سازی ضد Zip-Bomb ‏(۱۲۰×) |
| امنیت | Zip-Slip/Path-Traversal، پسوندهای اجرایی مسدود، فایل مخفی، اسکن محتوایی (`eval`، `document.cookie`، Top-Navigation، iframe خارجی، `javascript:`، `innerHTML`، Base64 طولانی، ارجاع اجرایی در HTML) با خروجی فایل + شماره خط + قطعه‌کد + عبارت پیداشده، توضیح علت و راه اصلاح هر قانون (`explainIssue`) |
| نمایش | پیش‌نمایش کامل و ایزوله: بازنویسی خودکار `src/href` در HTML و `url()`/`@import` در CSS، شیم `fetch`/`XMLHttpRequest`/لینک برای مسیرهای نسبی، fallback به فایل ورودی (entry)، سرو باینری تصاویر/فونت‌ها، هدر CSP سخت‌گیرانه + سندباکس iframe بدون `allow-same-origin` |
| محصولات | CRUD محصول، انتشار/پیش‌نویس، حذف آبشاری (محصول+فایل‌ها+اسکن‌ها)، فهرست فایل‌ها با/بدون محتوا، آمار داشبورد و گزارش‌های اسکن |
| وضعیت | Store قابل مشاهده (Observable) بدون فریم‌ورک با Eventهای تایپ‌دار برای اتصال هر UI |

## ساختار

```
src/
  core/          # منطق خالص: security-scan, upload-processor, preview-engine, file-tree
  state/         # showcase-store: مدیریت وضعیت + اکشن‌های آپلود/انتشار/حذف
  services/      # api-client: کلاینت HTTP همان endpointهای نسخه اصلی
  types/         # تمام تایپ‌ها و قرارداد ShowcaseRepository
server/
  handlers.ts    # هندلرهای سمت سرور (محصولات، فایل‌ها، اسکن، آمار، آپلود، پیش‌نمایش)
examples/        # اتصال به UI کاملاً مستقل: vanilla JS و React hook
tests/           # تست‌های vitest
scripts/verify.mjs  # تست دود (smoke) بدون نیاز به نصب devDependencyها
```

## نصب و استفاده سریع

```bash
npm install negarafarin-showcase-core   # یا همین پوشه را در پروژه کپی کنید
npm run build                            # خروجی dist/
```

### ۱) فقط پردازش و اسکن در مرورگر/Node

```ts
import { processUploadFile, validateFileSet } from 'negarafarin-showcase-core';

const result = await processUploadFile(file); // File یا {name,size,arrayBuffer(),text()}
console.log(result.files, result.threats, result.warnings);
if (result.threats.length === 0) {
  // ارسال result.files به سرور شما (POST /api/upload-zip)
}
const serverCheck = validateFileSet(result.files); // همان اعتبارسنجی سمت سرور نسخه اصلی
```

### ۲) Store کامل برای UI دلخواه شما

```ts
import { HttpShowcaseApiClient, ShowcaseStore } from 'negarafarin-showcase-core';

const store = new ShowcaseStore(new HttpShowcaseApiClient('https://your-host'));
const unsubscribe = store.subscribe((state, event) => {
  // اینجا UI خودتان را با state رندر کنید؛ event.type مشخص می‌کند چه رخ داده
});
await store.loadAll();
await store.processFile(fileInput.files[0]);
await store.publish({ title: 'قالب من', price: 490000, status: 'published' });
const iframeUrl = store.previewUrl(productId); // با sandbox ثابت PREVIEW_SANDBOX در iframe خودتان
```

### ۳) پیش‌نمایش ایزوله در هر UI

```ts
import { describePreview } from 'negarafarin-showcase-core';
const p = describePreview('/api/preview', 42);
// <iframe src={p.url} sandbox={p.sandbox} referrerPolicy={p.referrerPolicy}>
```

## API مرجع

### Core
- `processUploadFile(file)` → `UploadProcessResult` — نقطه ورود واحد آپلود (ZIP/HTML/MHTML)
- `processZip` / `processHtmlFile` / `processMhtmlFile` — پردازشگر اختصاصی هر فرمت
- `scanTextContent(path, content)` → `Issue[]` — اسکن محتوایی با line/snippet/source/matched
- `validateFileSet(files)` → `{threats, warnings, totalSize, hasEntry, status}` — اعتبارسنجی کامل سمت سرور
- `explainIssue(rule)` → `{cause, fix}` — توضیح فارسی علت و راه اصلاح هر قانون
- `parseIssues(json)` — پارس لیست‌های ذخیره‌شده روی رکورد اسکن
- `LIMITS`, `BLOCKED_EXTENSIONS`, `SERVER_BLOCKED_EXTENSIONS`, `isPathTraversal`
- `buildPreviewUrl`, `describePreview`, `rewriteHtmlContent`, `rewriteCssContent`, `buildFetchShim`, `resolveRelativePath`, `normalizePath`, `previewContentType`, `PREVIEW_CSP`, `PREVIEW_SANDBOX`
- `buildFileTree`, `formatSize`, `formatPrice`, `sanitizeRelativePath`, `MIME_BY_EXTENSION`, `TEXT_EXTENSIONS`, `extensionOf`

### State (`ShowcaseStore`)
متدها: `getState`, `subscribe`, `loadAll`, `loadPublished`, `loadProductFiles`, `selectProduct`, `processFile`, `publish`, `toggleStatus`, `removeProduct`, `previewUrl`
Eventها: `products:loaded`, `files:loaded`, `scans:loaded`, `stats:loaded`, `upload:processed`, `upload:blocked`, `product:published`, `product:updated`, `product:deleted`, `selection:changed`, `error`

### Services (`HttpShowcaseApiClient`)
`listProducts`, `createProduct`, `updateProduct`, `deleteProduct`, `listFiles`, `deleteFile`, `listScans`, `getStats`, `publishUpload` (خطای مسدودشدن با `UploadBlockedError` شامل threats/warnings پرتاب می‌شود)، `previewUrl`

### Server (`negarafarin-showcase-core/server`)
`handleProducts`, `handleProductFiles`, `handleScans`, `handleStats`, `handleUploadZip`, `handlePreview` — هر کدام `(repo, ...) → {status, headers, body, bytes?}`

## اتصال سرور (Server wiring) — مثال Vercel/Express

```ts
import { handleUploadZip, handlePreview /* ... */ } from 'negarafarin-showcase-core/server';
// repo: پیاده‌سازی ShowcaseRepository روی دیتابیس شما (در نسخه اصلی: Supabase Postgres)
export default async function handler(req, res) {
  const out = req.url.startsWith('/api/preview')
    ? await handlePreview(repo, req.query)
    : await handleUploadZip(repo, req.body);
  Object.entries(out.headers).forEach(([k, v]) => res.setHeader(k, v));
  return out.bytes ? res.status(out.status).send(Buffer.from(out.bytes)) : res.status(out.status).json(out.body);
}
```

## زیرساخت و وابستگی‌های ضروری (صریح)

1. **Runtime:** مرورگر مدرن یا Node ≥ 18 (برای سرور). تنها وابستگی runtime: `jszip@^3.10.1`.
2. **دیتابیس (برای هندلرهای سرور):** هر دیتابیسی که قرارداد `ShowcaseRepository` را پیاده کند. نسخه اصلی از Supabase/Postgres با سه جدول استفاده می‌کرد:

```sql
create table products (id serial primary key, title text not null, slug text, description text, category text, price integer default 0, original_price integer default 0, tech_stack text, status text default 'draft', cover_gradient text, version text default '1.0.0', sales integer default 0, rating numeric default 5, pages_count integer default 1, created_at timestamptz default now(), updated_at timestamptz default now());
create table product_files (id serial primary key, product_id integer not null references products(id), file_path text not null, mime_type text, size_bytes integer default 0, content_text text, content_base64 text, is_entry boolean default false, sha256 text, created_at timestamptz default now());
create table security_scans (id serial primary key, product_id integer not null references products(id), status text default 'passed', threats text default '[]', warnings text default '[]', total_files integer default 0, total_size integer default 0, scanned_at timestamptz default now());
```

3. **هاست فایل پیش‌نمایش:** هندلر `handlePreview` باید روی همان دامنه (یا زیردامنه جدا — حتی امن‌تر) سرو شود؛ ایزولاسیون با سندباکس iframe بدون `allow-same-origin` + هدر CSP تأمین می‌شود و به کوکی/نشست سایت شما وابسته نیست.
4. **احراز هویت:** در نسخه اصلی، انتشار از پنل مدیریتِ واردشده (Supabase Auth) انجام می‌شد اما خود ماژول به سیستم auth خاصی وابسته نیست؛ جلوی `handleUploadZip` گارد احراز هویت خودتان را بگذارید.
5. **بدون نیاز به:** هیچ CSS/فونت/تصویر/فایل استاتیکی از سایت اصلی؛ هیچ سرویس خارجی دیگری (بدون کلید API).

## آپلود در گیت‌هاب (محدودیت‌ها و قوانین)

- این پکیج عمداً بدون `node_modules` و بدون `dist` آماده انتشار است؛ حجم سورس چند صد KB است — بسیار پایین‌تر از سقف‌های گیت‌هاب (هشدار روی فایل تکی >۵۰MB و مسدودی >۱۰۰MB؛ پیشنهاد گیت‌هاب برای ریپو <۱GB و ایده‌آل <۵GB).
- فایل ZIP تحویلی همین ساختار را دارد؛ کافی است آن را Extract و محتویات پوشه را `git init && git add . && git commit && git push` کنید. `.gitignore` آماده داخل پکیج است.
- هیچ فایل باینری بزرگ، کلید، `.env` یا داده کاربری داخل پکیج نیست؛ لایسنس MIT در ریشه قرار دارد.

## تست و تطبیق با نسخه اصلی

```bash
npm install
npm run verify   # build + smoke test روی خروجی dist (اسکن، بازنویسی HTML/CSS، درخت فایل، ZIP نمونه)
npm test         # vitest: security-scan, preview-engine, upload-processor
```

چک‌لیست تطبیق رفتاری که تست‌ها پوشش می‌دهند: همان سقف‌ها و پیام‌های خطا، همان برچسب قوانین اسکن، Zip-Slip و پسوند اجرایی مسدود، نبود index.html مسدود، نسبت Zip-Bomb، بازنویسی مسیرهای نسبی CSS/HTML، fallback فایل ورودی، درخت فایل و قالب‌بندی حجم/قیمت.

## لایسنس
MIT — استودیو نگارآفرین
