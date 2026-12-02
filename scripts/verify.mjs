/** Smoke verification against dist/ — mirrors the vitest expectations without extra installs. Run: npm run verify */
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { processUploadFile, validateFileSet, scanTextContent, resolveRelativePath, rewriteHtmlContent, buildFileTree, formatSize } from '../dist/src/index.js';

// 1) scan rules + source location
const issues = scanTextContent('js/app.js', 'const a=1;\ndocument.cookie;');
assert.equal(issues[0].line, 2);
assert.equal(issues[0].source, 'js/app.js:2');

// 2) path resolution / rewriting
assert.equal(resolveRelativePath('pages/home.html', '../css/style.css'), 'css/style.css');
assert.ok(rewriteHtmlContent('<head></head><img src="a.png">', 9, 'index.html').includes('pid=9'));

// 3) zip extraction end-to-end
const zip = new JSZip();
zip.file('index.html', '<html><body>سلام</body></html>');
zip.file('css/style.css', 'body{}');
const bytes = await zip.generateAsync({ type: 'uint8array' });
const file = { name: 'demo.zip', size: bytes.length, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), text: async () => new TextDecoder().decode(bytes) };
const result = await processUploadFile(file);
assert.equal(result.fileCount, 2);
assert.equal(result.threats.length, 0);
assert.equal(validateFileSet(result.files).status, 'passed');
assert.equal(buildFileTree(result.files)[0].name, 'index.html');
assert.equal(formatSize(2048), '2.0 KB');

// 4) blocked set
const blocked = validateFileSet([{ file_path: '../x.php', size_bytes: 1, content_text: null, is_entry: false }]);
assert.equal(blocked.status, 'blocked');

console.log('showcase-core verify: ALL CHECKS PASSED');
