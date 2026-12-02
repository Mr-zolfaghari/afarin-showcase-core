/**
 * Framework-agnostic state management for the samples & products section.
 * Consolidates every state + action that lived in the original React pages
 * (Home/Products/ProductDetail/Admin) into one observable store.
 * Any UI (React, Vue, vanilla, CLI) subscribes and renders `state`.
 */
import { processUploadFile, type UploadBlob } from '../core/upload-processor.js';
import type { ShowcaseApi } from '../services/api-client.js';
import type { Issue, Product, ProductFile, ProductFormInput, PublishResult, SecurityScan, ShowcaseStats, UploadProcessResult } from '../types/index.js';

export type ShowcaseEvent =
  | { type: 'products:loaded'; products: Product[] }
  | { type: 'files:loaded'; productId: number; files: ProductFile[] }
  | { type: 'scans:loaded'; scans: SecurityScan[] }
  | { type: 'stats:loaded'; stats: ShowcaseStats }
  | { type: 'upload:processed'; result: UploadProcessResult }
  | { type: 'upload:blocked'; threats: Issue[]; warnings: Issue[] }
  | { type: 'product:published'; result: PublishResult }
  | { type: 'product:updated'; product: Product }
  | { type: 'product:deleted'; id: number }
  | { type: 'selection:changed'; productId: number | null }
  | { type: 'error'; message: string };

export interface ShowcaseState {
  products: Product[];
  filesByProduct: Record<number, ProductFile[]>;
  scans: SecurityScan[];
  stats: ShowcaseStats | null;
  selectedProductId: number | null;
  upload: UploadProcessResult | null;
  loading: boolean;
  publishing: boolean;
  error: string | null;
}

const initialState = (): ShowcaseState => ({
  products: [], filesByProduct: {}, scans: [], stats: null,
  selectedProductId: null, upload: null, loading: false, publishing: false, error: null,
});

type Listener = (state: ShowcaseState, event: ShowcaseEvent) => void;

export class ShowcaseStore {
  private state: ShowcaseState = initialState();
  private listeners = new Set<Listener>();

  constructor(private api: ShowcaseApi) {}

  getState(): ShowcaseState { return this.state; }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(event: ShowcaseEvent, patch: Partial<ShowcaseState> = {}): void {
    this.state = { ...this.state, ...patch };
    for (const l of this.listeners) l(this.state, event);
  }

  private fail(message: string): void {
    this.emit({ type: 'error', message }, { error: message, loading: false, publishing: false });
  }

  /** Original: Home/Products/Admin loaded lists + stats + scans in parallel. */
  async loadAll(): Promise<void> {
    this.state = { ...this.state, loading: true, error: null };
    try {
      const [products, scans, stats] = await Promise.all([this.api.listProducts(), this.api.listScans(), this.api.getStats()]);
      this.emit({ type: 'products:loaded', products }, { products, loading: false });
      this.emit({ type: 'scans:loaded', scans }, { scans });
      this.emit({ type: 'stats:loaded', stats }, { stats });
    } catch (e: any) { this.fail(e?.message || 'خطا در بارگذاری'); }
  }

  async loadPublished(): Promise<void> {
    try {
      const products = await this.api.listProducts({ status: 'published' });
      this.emit({ type: 'products:loaded', products }, { products });
    } catch (e: any) { this.fail(e?.message || 'خطا در بارگذاری محصولات'); }
  }

  async loadProductFiles(productId: number, includeContent = false): Promise<ProductFile[]> {
    try {
      const files = await this.api.listFiles(productId, includeContent);
      const filesByProduct = { ...this.state.filesByProduct, [productId]: files };
      this.emit({ type: 'files:loaded', productId, files }, { filesByProduct });
      return files;
    } catch (e: any) { this.fail(e?.message || 'خطا در بارگذاری فایل‌ها'); return []; }
  }

  selectProduct(productId: number | null): void {
    this.emit({ type: 'selection:changed', productId }, { selectedProductId: productId });
  }

  /** Original admin flow: browser-side extraction + scan; blocked threats stop the flow. */
  async processFile(file: UploadBlob): Promise<UploadProcessResult> {
    const result = await processUploadFile(file);
    this.emit({ type: 'upload:processed', result }, { upload: result, error: null });
    if (result.threats.length) this.emit({ type: 'upload:blocked', threats: result.threats, warnings: result.warnings }, { upload: result });
    return result;
  }

  /** Original admin flow: publish = server re-scan + create product + store files + record scan, then reload lists. */
  async publish(form: ProductFormInput): Promise<PublishResult> {
    const upload = this.state.upload;
    if (!upload) throw new Error('ابتدا یک فایل را پردازش کنید');
    if (upload.threats.length) throw new Error('اسکن امنیتی (کلاینت) آپلود را مسدود کرده است. ابتدا تهدیدها را برطرف کنید.');
    if (!form.title?.trim()) throw new Error('عنوان محصول الزامی است');
    this.state = { ...this.state, publishing: true, error: null };
    try {
      const result = await this.api.publishUpload(form, upload.files);
      this.emit({ type: 'product:published', result }, { publishing: false });
      await this.loadAll();
      if (result.product?.id) await this.loadProductFiles(result.product.id);
      return result;
    } catch (e: any) {
      this.fail(e?.message || 'خطا در انتشار');
      throw e;
    }
  }

  /** Original admin toggle: published <-> draft, then reload. */
  async toggleStatus(product: Product): Promise<void> {
    const status = product.status === 'published' ? 'draft' : 'published';
    const updated = await this.api.updateProduct({ id: product.id, status });
    this.emit({ type: 'product:updated', product: updated });
    await this.loadAll();
  }

  /** Original admin delete: product + all its files + its scans (server cascades), then reload. */
  async removeProduct(id: number): Promise<void> {
    await this.api.deleteProduct(id);
    this.emit({ type: 'product:deleted', id });
    await this.loadAll();
  }

  previewUrl(productId: number | string, file?: string): string {
    return this.api.previewUrl(productId, file);
  }
}
