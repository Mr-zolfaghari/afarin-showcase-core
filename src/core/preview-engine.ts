/**
 * Isolated preview engine — extracted from the original server preview route (api/preview.js).
 * Responsibilities: safe path normalization, relative-path resolution, HTML/CSS reference
 * rewriting, the fetch/XHR shim injected into preview documents, CSP/sandbox policy.
 * Nothing here knows about any UI; pair buildPreviewUrl + PREVIEW_SANDBOX with any <iframe>.
 */

export const PREVIEW_CSP = "default-src * data: blob: 'unsafe-inline' 'unsafe-eval'; script-src * data: blob: 'unsafe-inline' 'unsafe-eval'; style-src * data: blob: 'unsafe-inline'; img-src * data: blob:; font-src * data: blob:; connect-src * data: blob:; media-src * data: blob:; frame-src * data: blob:; object-src 'none'; frame-ancestors *; sandbox allow-scripts allow-forms allow-popups allow-modals allow-downloads";

/** iframe sandbox used by every original preview surface. Deliberately WITHOUT allow-same-origin / allow-top-navigation. */
export const PREVIEW_SANDBOX = 'allow-scripts allow-forms allow-popups allow-modals allow-downloads';
export const PREVIEW_REFERRER_POLICY = 'no-referrer';

export function normalizePath(p: string): string {
  const parts: string[] = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') parts.pop();
    else parts.push(seg);
  }
  return parts.join('/');
}

/** Resolve a relative reference (from baseFile) to a normalized in-product path, or null for external/anchor/data URLs. */
export function resolveRelativePath(baseFile: string, rel: string): string | null {
  if (!rel) return null;
  const t = rel.trim();
  if (/^(https?:)?\/\//i.test(t) || t.startsWith('data:') || t.startsWith('blob:') || t.startsWith('#') || t.startsWith('mailto:') || t.startsWith('tel:') || t.startsWith('javascript:')) return null;
  let clean = t.split('#')[0].split('?')[0];
  if (!clean) return null;
  try { clean = decodeURIComponent(clean); } catch { /* keep */ }
  if (clean.startsWith('/')) return normalizePath(clean.slice(1));
  const baseDir = baseFile.includes('/') ? baseFile.slice(0, baseFile.lastIndexOf('/') + 1) : '';
  return normalizePath(baseDir + clean);
}

/** Canonical preview URL (same shape as the original frontend): `${base}?pid=<id>&file=<path>` */
export function buildPreviewUrl(previewBase: string, productId: number | string, file = 'index.html'): string {
  const base = previewBase || '/api/preview';
  return `${base}?pid=${encodeURIComponent(String(productId))}&file=${encodeURIComponent(normalizePath(file))}`;
}

export interface PreviewDescriptor {
  url: string;
  sandbox: string;
  referrerPolicy: string;
  /** Response headers the file server must send (see server/handlers). */
  headers: Record<string, string>;
}

export function describePreview(previewBase: string, productId: number | string, file = 'index.html'): PreviewDescriptor {
  return {
    url: buildPreviewUrl(previewBase, productId, file),
    sandbox: PREVIEW_SANDBOX,
    referrerPolicy: PREVIEW_REFERRER_POLICY,
    headers: {
      'Content-Security-Policy': PREVIEW_CSP,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Referrer-Policy': 'no-referrer',
    },
  };
}

/** The fetch/XHR/link shim injected as the first <script> of every preview HTML document. */
export function buildFetchShim(productId: number | string, baseDir: string): string {
  const pid = JSON.stringify(String(productId));
  const base = JSON.stringify(baseDir);
  return `<script>(function(){var PID=${pid};var BASE_DIR=${base};function rr(u){try{if(typeof u!=='string'||!u)return u;if(/^(https?:)?\\/\\//i.test(u)||u.indexOf('data:')===0||u.indexOf('blob:')===0||u.indexOf('/api/preview')===0)return u;var resolved=new URL(u,'http://preview.local/'+BASE_DIR).pathname.slice(1);try{resolved=decodeURIComponent(resolved)}catch(e){}return '/api/preview?pid='+encodeURIComponent(PID)+'&file='+encodeURIComponent(resolved);}catch(e){return u}}var of=window.fetch;if(of){window.fetch=function(input,init){try{if(typeof input==='string')input=rr(input);else if(input&&input.url){input=new Request(rr(input.url),input)}}catch(e){}return of.call(this,input,init)}}var oo=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){try{arguments[1]=rr(u)}catch(e){}return oo.apply(this,arguments)};document.addEventListener('click',function(e){var a=e.target&&e.target.closest?e.target.closest('a'):null;if(a){var h=a.getAttribute('href');if(h&&!/^https?:/i.test(h)&&h.charAt(0)!=='#'){e.preventDefault();window.location.href=rr(h)}}},true);})();</script>`;
}

/** Rewrite src/href of an HTML document and inject the shim (identical algorithm to api/preview.js). */
export function rewriteHtmlContent(html: string, productId: number | string, currentFile: string, previewBase = '/api/preview'): string {
  const baseDir = currentFile.includes('/') ? currentFile.slice(0, currentFile.lastIndexOf('/') + 1) : '';
  const shim = buildFetchShim(productId, baseDir);
  let content = html.replace(/\b(src|href)\s*=\s*(["'])(.*?)\2/gi, (m, attr, q, val) => {
    const r = resolveRelativePath(currentFile, val);
    return r ? `${attr}=${q}${previewBase}?pid=${encodeURIComponent(String(productId))}&file=${encodeURIComponent(r)}${q}` : m;
  });
  if (/<head[^>]*>/i.test(content)) content = content.replace(/<head[^>]*>/i, (m) => m + shim);
  else content = shim + content;
  return content;
}

/** Rewrite url(...) and @import references inside CSS. */
export function rewriteCssContent(css: string, productId: number | string, currentFile: string, previewBase = '/api/preview'): string {
  let content = css.replace(/url\(\s*(["']?)([^)'"]+)\1\s*\)/gi, (m, _q, val) => {
    const r = resolveRelativePath(currentFile, String(val).trim());
    return r ? `url("${previewBase}?pid=${encodeURIComponent(String(productId))}&file=${encodeURIComponent(r)}")` : m;
  });
  content = content.replace(/@import\s+(["'])([^"']+)\1/gi, (m, _q, val) => {
    const r = resolveRelativePath(currentFile, val);
    return r ? `@import "${previewBase}?pid=${encodeURIComponent(String(productId))}&file=${encodeURIComponent(r)}"` : m;
  });
  return content;
}

/** Content-Type the preview server returns for a stored file (mirrors api/preview.js). */
export function previewContentType(mime: string): string {
  if (mime.includes('text/html')) return 'text/html; charset=utf-8';
  if (mime.includes('text/css')) return 'text/css; charset=utf-8';
  if (mime.includes('json')) return 'application/json; charset=utf-8';
  if (mime.includes('javascript')) return 'text/javascript; charset=utf-8';
  if (mime.includes('svg')) return 'image/svg+xml';
  if (mime.startsWith('image/') || mime.startsWith('font/') || mime.startsWith('video/') || mime.startsWith('audio/')) return mime;
  return `${mime}; charset=utf-8`;
}
