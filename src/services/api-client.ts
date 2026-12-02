/**
 * HTTP service layer — identical endpoints, payloads and error semantics to the
 * original frontend calls (fetch('/api/products'), '/api/upload-zip', ...).
 * Point `baseUrl` at any host that implements the server handlers in server/handlers.ts.
 */
import type { Issue, Product, ProductFile, ProductFormInput, PublishResult, SecurityScan, ShowcaseStats } from '../types/index.js';

export class UploadBlockedError extends Error {
  threats: Issue[];
  warnings: Issue[];
  blocked = true;
  constructor(message: string, threats: Issue[] = [], warnings: Issue[] = []) {
    super(message);
    this.name = 'UploadBlockedError';
    this.threats = threats;
    this.warnings = warnings;
  }
}

export interface ShowcaseApi {
  listProducts(filter?: { status?: string; category?: string }): Promise<Product[]>;
  createProduct(input: ProductFormInput): Promise<Product>;
  updateProduct(patch: Partial<Product> & { id: number }): Promise<Product>;
  deleteProduct(id: number): Promise<{ ok: true }>;
  listFiles(productId: number, includeContent?: boolean): Promise<ProductFile[]>;
  deleteFile(id: number): Promise<{ ok: true }>;
  listScans(): Promise<SecurityScan[]>;
  getStats(): Promise<ShowcaseStats>;
  publishUpload(product: ProductFormInput, files: import('../types/index.js').ProcessedFile[]): Promise<PublishResult>;
  previewUrl(productId: number | string, file?: string): string;
}

export class HttpShowcaseApiClient implements ShowcaseApi {
  constructor(private baseUrl = '', private previewBase = '/api/preview') {}

  private async req<T>(path: string, init?: RequestInit): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, { headers: { 'Content-Type': 'application/json' }, ...init });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if ((data as any)?.blocked || (data as any)?.threats) throw new UploadBlockedError((data as any).error || 'اسکن امنیتی سرور، آپلود را مسدود کرد', (data as any).threats || [], (data as any).warnings || []);
      throw new Error((data as any)?.error || `Request failed: ${res.status}`);
    }
    return data as T;
  }

  listProducts(filter: { status?: string; category?: string } = {}): Promise<Product[]> {
    const q = new URLSearchParams();
    if (filter.status) q.set('status', filter.status);
    if (filter.category) q.set('category', filter.category);
    const suffix = q.toString() ? `?${q}` : '';
    return this.req(`/api/products${suffix}`);
  }
  createProduct(input: ProductFormInput): Promise<Product> {
    return this.req('/api/products', { method: 'POST', body: JSON.stringify(input) });
  }
  updateProduct(patch: Partial<Product> & { id: number }): Promise<Product> {
    return this.req('/api/products', { method: 'PUT', body: JSON.stringify(patch) });
  }
  deleteProduct(id: number): Promise<{ ok: true }> {
    return this.req('/api/products', { method: 'DELETE', body: JSON.stringify({ id }) });
  }
  listFiles(productId: number, includeContent = false): Promise<ProductFile[]> {
    return this.req(`/api/product-files?product_id=${productId}${includeContent ? '&include_content=1' : ''}`);
  }
  deleteFile(id: number): Promise<{ ok: true }> {
    return this.req('/api/product-files', { method: 'DELETE', body: JSON.stringify({ id }) });
  }
  listScans(): Promise<SecurityScan[]> {
    return this.req('/api/scans');
  }
  getStats(): Promise<ShowcaseStats> {
    return this.req('/api/stats');
  }
  publishUpload(product: ProductFormInput, files: import('../types/index.js').ProcessedFile[]): Promise<PublishResult> {
    return this.req('/api/upload-zip', {
      method: 'POST',
      body: JSON.stringify({
        product,
        files: files.map((f) => ({ file_path: f.file_path, mime_type: f.mime_type, size_bytes: f.size_bytes, content_text: f.content_text, content_base64: f.content_base64, is_entry: f.is_entry })),
      }),
    });
  }
  previewUrl(productId: number | string, file = 'index.html'): string {
    return `${this.previewBase}?pid=${encodeURIComponent(String(productId))}&file=${encodeURIComponent(file)}`;
  }
}
