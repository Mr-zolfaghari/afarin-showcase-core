/** File-tree + size helpers used by the original detail/admin views. */
export interface FileTreeNode {
  name: string;
  path: string;
  children: FileTreeNode[];
  isFile: boolean;
  size?: number;
}

export function buildFileTree(files: { file_path: string; size_bytes?: number }[]): FileTreeNode[] {
  const root: FileTreeNode = { name: 'root', path: '', children: [], isFile: false };
  files.forEach((f) => {
    const parts = f.file_path.split('/');
    let cur = root;
    parts.forEach((part, i) => {
      let nxt = cur.children.find((c) => c.name === part);
      if (!nxt) {
        nxt = { name: part, path: parts.slice(0, i + 1).join('/'), children: [], isFile: i === parts.length - 1, size: f.size_bytes };
        cur.children.push(nxt);
      }
      cur = nxt;
    });
  });
  return root.children;
}

export function formatSize(b: number): string {
  if (b < 1024) return b + ' B';
  if (b < 1024 * 1024) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1024 / 1024).toFixed(2) + ' MB';
}

/** Format a price the way the original storefront does (fa-IR grouping, 0 = free). */
export function formatPrice(n: number): string {
  return n === 0 ? 'رایگان' : n.toLocaleString('fa-IR') + ' تومان';
}
