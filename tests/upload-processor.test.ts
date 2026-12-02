import { describe, it, expect } from 'vitest';
import JSZip from 'jszip';
import { processUploadFile, processHtmlFile } from '../src/core/upload-processor.js';

function blobOf(name: string, data: string | Uint8Array) {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  return {
    name,
    size: bytes.length,
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
    text: async () => new TextDecoder().decode(bytes),
  };
}

describe('upload-processor (original pipeline)', () => {
  it('extracts a zip with html/css/json and marks the entry', async () => {
    const zip = new JSZip();
    zip.file('index.html', '<html><head><link href="style.css"></head><body>hi</body></html>');
    zip.file('style.css', 'body{color:red}');
    zip.file('data.json', '{"a":1}');
    const bytes = await zip.generateAsync({ type: 'uint8array' });
    const r = await processUploadFile(blobOf('sample.zip', bytes));
    expect(r.fileCount).toBe(3);
    expect(r.files.find((f) => f.is_entry)?.file_path).toBe('index.html');
    expect(r.threats).toHaveLength(0);
  });
  it('blocks executable files inside a zip', async () => {
    const zip = new JSZip();
    zip.file('index.html', '<html></html>');
    zip.file('run.exe', new Uint8Array([1, 2, 3]));
    const bytes = await zip.generateAsync({ type: 'uint8array' });
    const r = await processUploadFile(blobOf('bad.zip', bytes));
    expect(r.threats.map((t) => t.rule).join(' ')).toContain('مسدود');
  });
  it('rejects a non-html single file and warns about unresolved refs', async () => {
    const bad = await processHtmlFile(blobOf('page.html', 'just some text'));
    expect(bad.threats.length).toBeGreaterThan(0);
    const ok = await processHtmlFile(blobOf('page.html', '<html><body><img src="missing.png"></body></html>'));
    expect(ok.warnings.map((w) => w.rule).join(' ')).toContain('همراه‌نشده');
  });
});
