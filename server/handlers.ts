/**
 * Server handlers — framework-agnostic extraction of the original Vercel API routes
 * (api/products.js, api/product-files.js, api/scans.js, api/stats.js, api/upload-zip.js, api/preview.js).
 * Each handler takes plain data and a ShowcaseRepository, and returns { status, headers, body, bytes? }.
 * Wire them to Express/Fastify/Next/Vercel in a few lines (see README "Server wiring").
 * Node-only imports (node:crypto) live here, never in the browser core.
 */
import { createHash } from 'node:crypto';
import { normalizePath, previewContentType, rewriteCssContent, rewriteHtmlContent, PREVIEW_CSP } from '../src/core/preview-engine.js';
import { LIMITS, validateFileSet } from '../src/core/security-scan.js';
import type { HandlerResponse, Product, ShowcaseRepository } from '../src/types/index.js';

const json = (status: number, body: unknown): HandlerResponse => ({ status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Access-Control-Allow-Origin': '*' }, body });
const slugify = (title: string, slug?: string) => (slug || title || '').toString().trim().replace(/\s+/g, '-').replace(/[^\w\-\u0600-\u06FF]/g, '').slice(0, 80) || `product-${Date.now()}`;

export async function handleProducts(repo: ShowcaseRepository, method: string, query: Record<string, string> = {}, body: any = {}): Promise<HandlerResponse> {
  if (method === 'GET') return json(200, await repo.listProducts({ status: query.status, category: query.category && query.category !== 'همه' ? query.category : undefined }));
  if (method === 'POST') {
    if (!body.title) return json(400, { error: 'عنوان محصول الزامی است' });
    const product = await repo.insertProduct({
      title: body.title, slug: slugify(body.title, body.slug), description: body.description || '', category: body.category || 'قالب وب‌سایت',
      price: Number(body.price || 0), original_price: Number(body.original_price || 0), tech_stack: body.tech_stack || 'HTML · CSS · JavaScript',
      status: body.status || 'draft', cover_gradient: body.cover_gradient || 'from-teal-600 to-cyan-500', version: body.version || '1.0.0',
      sales: Number(body.sales || 0), rating: Number(body.rating || 5), pages_count: Number(body.pages_count || 1),
    });
    return json(201, product);
  }
  if (method === 'PUT') {
    if (!body.id) return json(400, { error: 'id الزامی است' });
    const patch: Partial<Product> = {};
    (['title', 'slug', 'description', 'category', 'tech_stack', 'status', 'cover_gradient', 'version'] as const).forEach((k) => { if (body[k] !== undefined) (patch as any)[k] = body[k]; });
    (['price', 'original_price', 'sales', 'pages_count'] as const).forEach((k) => { if (body[k] !== undefined) (patch as any)[k] = Number(body[k]); });
    if (body.rating !== undefined) patch.rating = Number(body.rating);
    patch.updated_at = new Date().toISOString();
    return json(200, await repo.updateProduct(body.id, patch));
  }
  if (method === 'DELETE') {
    const id = body?.id || query.id;
    if (!id) return json(400, { error: 'id الزامی است' });
    await repo.deleteFilesOfProduct(Number(id));
    await repo.deleteScansOfProduct(Number(id));
    await repo.deleteProduct(Number(id));
    return json(200, { ok: true });
  }
  return json(405, { error: 'Method not allowed' });
}

export async function handleProductFiles(repo: ShowcaseRepository, method: string, query: Record<string, string> = {}): Promise<HandlerResponse> {
  if (method !== 'GET') return json(405, { error: 'Method not allowed' });
  const files = await repo.listFiles(Number(query.product_id), query.include_content === '1');
  // List responses omit contents unless include_content=1 (same as the original route).
  return json(200, query.include_content === '1' ? files : files.map(({ content_text, content_base64, ...rest }) => rest));
}

export async function handleScans(repo: ShowcaseRepository): Promise<HandlerResponse> {
  return json(200, await repo.listScans(100));
}

export async function handleStats(repo: ShowcaseRepository): Promise<HandlerResponse> {
  const [products, files, scans] = await Promise.all([repo.listProducts(), repo.listAllFilesMeta(), repo.listScans(1000)]);
  const categories: Record<string, number> = {};
  products.forEach((x) => { categories[x.category] = (categories[x.category] || 0) + 1; });
  return json(200, {
    totalProducts: products.length,
    published: products.filter((x) => x.status === 'published').length,
    drafts: products.filter((x) => x.status !== 'published').length,
    totalFiles: files.length,
    totalSize: files.reduce((a, x) => a + (x.size_bytes || 0), 0),
    totalScans: scans.length,
    blockedScans: scans.filter((x) => x.status === 'blocked').length,
    warningScans: scans.filter((x) => x.status === 'warning').length,
    totalSales: products.reduce((a, x) => a + (x.sales || 0), 0),
    revenue: products.reduce((a, x) => a + (x.sales || 0) * (x.price || 0), 0),
    categories,
    recent: products.slice(0, 5),
  });
}

/** Publish pipeline: independent server re-validation, product insert, file insert (chunks of 20), SHA-256 per file, scan record. */
export async function handleUploadZip(repo: ShowcaseRepository, body: any): Promise<HandlerResponse> {
  const meta = body?.product || {};
  const files = body?.files || [];
  if (!meta.title) return json(400, { error: 'عنوان محصول الزامی است' });
  if (!Array.isArray(files) || files.length === 0) return json(400, { error: 'هیچ فایلی در ZIP یافت نشد' });
  const { threats, warnings, totalSize } = validateFileSet(files.map((f: any) => ({ file_path: f.file_path || f.path || '', size_bytes: f.size_bytes, content_text: f.content_text, is_entry: f.is_entry })));
  if (threats.length) return json(400, { error: 'اسکن امنیتی سرور، آپلود را مسدود کرد', threats, warnings, blocked: true });
  const product = await repo.insertProduct({
    title: meta.title, slug: slugify(meta.title, meta.slug), description: meta.description || '', category: meta.category || 'قالب وب‌سایت',
    price: Number(meta.price || 0), original_price: Number(meta.original_price || 0), tech_stack: meta.tech_stack || 'HTML · CSS · JavaScript',
    status: meta.status || 'published', cover_gradient: meta.cover_gradient || 'from-teal-600 to-cyan-500', version: meta.version || '1.0.0',
    sales: 0, rating: 5, pages_count: files.filter((f: any) => (f.file_path || '').endsWith('.html')).length || 1,
  });
  const rows = files.map((f: any) => {
    const contentText = typeof f.content_text === 'string' ? f.content_text.slice(0, 1500000) : null;
    const sha256 = createHash('sha256').update(contentText || f.content_base64 || f.file_path || '').digest('hex');
    return { product_id: product.id, file_path: f.file_path || f.path, mime_type: f.mime_type || 'application/octet-stream', size_bytes: Number(f.size_bytes || 0), content_text: contentText, content_base64: f.content_base64 || null, is_entry: !!f.is_entry, sha256 };
  });
  for (let i = 0; i < rows.length; i += 20) await repo.insertFiles(rows.slice(i, i + 20));
  const status = warnings.length ? 'warning' : 'passed';
  const scan = await repo.insertScan({ product_id: product.id, status, threats: JSON.stringify(threats), warnings: JSON.stringify(warnings), total_files: files.length, total_size: totalSize, scanned_at: new Date().toISOString() });
  return json(201, { product, scan, warnings, threats, files: rows.length });
}

/** Isolated preview file serving: entry fallback, HTML/CSS rewriting, binary decode, CSP + sandbox headers. */
export async function handlePreview(repo: ShowcaseRepository, query: Record<string, string>): Promise<HandlerResponse> {
  const pid = query.pid || query.product_id;
  let file = normalizePath((query.file || 'index.html').toString());
  const baseHeaders: Record<string, string> = {
    'Content-Security-Policy': PREVIEW_CSP,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'Referrer-Policy': 'no-referrer',
    'Access-Control-Allow-Origin': '*',
  };
  if (!pid) return { status: 400, headers: baseHeaders, body: 'pid required' };
  if (file.includes('..')) return { status: 400, headers: baseHeaders, body: 'Invalid path' };
  let data = await repo.findFile(Number(pid), file);
  if (!data) {
    const entry = await repo.findEntryFile(Number(pid));
    if (entry && (file === 'index.html' || file === '')) { data = entry; file = entry.file_path; }
    else return { status: 404, headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }, body: `<!doctype html><html lang="fa" dir="rtl"><body style="font-family:sans-serif;padding:40px;text-align:center"><h2>فایل پیش‌نمایش یافت نشد</h2><p>${file}</p></body></html>` };
  }
  const mime = data.mime_type || 'application/octet-stream';
  if (data.content_base64 && !data.content_text) {
    const bytes = new Uint8Array(Buffer.from(data.content_base64, 'base64'));
    return { status: 200, headers: { ...baseHeaders, 'Content-Type': mime, 'Content-Length': String(bytes.length) }, body: '', bytes };
  }
  const content = data.content_text || '';
  if (mime.includes('text/html')) return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'text/html; charset=utf-8' }, body: rewriteHtmlContent(content, pid, file) };
  if (mime.includes('text/css')) return { status: 200, headers: { ...baseHeaders, 'Content-Type': 'text/css; charset=utf-8' }, body: rewriteCssContent(content, pid, file) };
  return { status: 200, headers: { ...baseHeaders, 'Content-Type': previewContentType(mime) }, body: content };
}

export { LIMITS };
