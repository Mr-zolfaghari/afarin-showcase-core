import { describe, it, expect } from 'vitest';
import { scanTextContent, validateFileSet, LIMITS } from '../src/core/security-scan.js';

describe('security-scan (original rules)', () => {
  it('flags eval with file, line, snippet and source', () => {
    const issues = scanTextContent('js/app.js', 'const a = 1;\neval("x");');
    expect(issues[0]).toMatchObject({ file: 'js/app.js', rule: 'استفاده از eval()', line: 2, source: 'js/app.js:2', count: 1 });
  });
  it('blocks Zip-Slip, executable extensions and missing entry', () => {
    const v = validateFileSet([{ file_path: '../evil.php', size_bytes: 10, content_text: null, is_entry: false }]);
    expect(v.status).toBe('blocked');
    expect(v.threats.map((t) => t.rule).join(' ')).toContain('Zip-Slip');
    expect(v.threats.map((t) => t.rule).join(' ')).toContain('index.html');
  });
  it('respects the single-file size limit constant', () => {
    expect(LIMITS.MAX_SINGLE_FILE).toBe(2 * 1024 * 1024);
    const v = validateFileSet([{ file_path: 'index.html', size_bytes: LIMITS.MAX_SINGLE_FILE + 1, content_text: '<html></html>', is_entry: true }]);
    expect(v.status).toBe('blocked');
  });
});
