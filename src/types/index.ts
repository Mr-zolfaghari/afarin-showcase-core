/** Core data structures of the NegarAfarin samples & products system (extracted 1:1 from the original app). */
export interface Product {
  id: number;
  title: string;
  slug: string;
  description: string;
  category: string;
  price: number;
  original_price: number;
  tech_stack: string;
  /** 'published' | 'draft' */
  status: string;
  cover_gradient: string;
  version: string;
  sales: number;
  rating: number;
  pages_count: number;
  created_at?: string;
  updated_at?: string;
}

export interface ProductFile {
  id?: number;
  product_id?: number;
  file_path: string;
  mime_type: string;
  size_bytes: number;
  content_text: string | null;
  content_base64: string | null;
  is_entry: boolean;
  sha256?: string;
  created_at?: string;
}

/** One security finding. `level` is 'blocked' (prevents publish) or 'warning' (sandbox-only execution). */
export interface Issue {
  file: string;
  rule: string;
  level: 'blocked' | 'warning' | string;
  count?: number;
  /** 1-based source line of the first match (new scans). */
  line?: number;
  /** Trimmed source line (max 180 chars). */
  snippet?: string;
  /** Canonical source reference, e.g. "js/app.js:12". */
  source?: string;
  /** The exact matched substring (max 80 chars). */
  matched?: string;
}

export interface SecurityScan {
  id: number;
  product_id: number;
  /** 'passed' | 'warning' | 'blocked' */
  status: string;
  /** JSON-stringified Issue[] (kept identical to the original storage format). */
  threats: string;
  /** JSON-stringified Issue[]. */
  warnings: string;
  total_files: number;
  total_size: number;
  scanned_at: string;
  products?: { title: string };
}

export interface ProcessedFile {
  file_path: string;
  mime_type: string;
  size_bytes: number;
  content_text: string | null;
  content_base64: string | null;
  is_entry: boolean;
}

export interface UploadProcessResult {
  files: ProcessedFile[];
  threats: Issue[];
  warnings: Issue[];
  totalSize: number;
  compressedSize: number;
  fileCount: number;
}

export interface ProductFormInput {
  title: string;
  description?: string;
  category?: string;
  price?: number;
  original_price?: number;
  tech_stack?: string;
  version?: string;
  status?: 'published' | 'draft' | string;
  cover_gradient?: string;
  slug?: string;
}

export interface PublishResult {
  product: Product;
  scan: SecurityScan | null;
  warnings: Issue[];
  threats: Issue[];
  files: number;
}

export interface ShowcaseStats {
  totalProducts: number;
  published: number;
  drafts: number;
  totalFiles: number;
  totalSize: number;
  totalScans: number;
  blockedScans: number;
  warningScans: number;
  totalSales: number;
  revenue: number;
  categories: Record<string, number>;
  recent: Product[];
}

/** Minimal persistence contract the server handlers need (Supabase/Postgres in the original). */
export interface ShowcaseRepository {
  listProducts(filter?: { status?: string; category?: string }): Promise<Product[]>;
  insertProduct(row: Omit<Product, 'id'> & Partial<Pick<Product, 'id'>>): Promise<Product>;
  updateProduct(id: number, patch: Partial<Product>): Promise<Product>;
  deleteProduct(id: number): Promise<void>;
  listFiles(productId: number, includeContent?: boolean): Promise<ProductFile[]>;
  findFile(productId: number, filePath: string): Promise<ProductFile | null>;
  findEntryFile(productId: number): Promise<ProductFile | null>;
  insertFiles(rows: ProductFile[]): Promise<void>;
  deleteFilesOfProduct(productId: number): Promise<void>;
  listScans(limit?: number): Promise<SecurityScan[]>;
  insertScan(row: Omit<SecurityScan, 'id'> & Partial<Pick<SecurityScan, 'id'>>): Promise<SecurityScan | null>;
  deleteScansOfProduct(productId: number): Promise<void>;
  listAllFilesMeta(): Promise<Pick<ProductFile, 'id' | 'size_bytes' | 'mime_type'>[]>;
}

export interface HandlerResponse {
  status: number;
  headers: Record<string, string>;
  body: unknown;
  /** Raw bytes when serving binary preview files. */
  bytes?: Uint8Array;
}
