import { describe, it, expect } from 'vitest';
import { resolveRelativePath, rewriteCssContent, rewriteHtmlContent, buildPreviewUrl, PREVIEW_SANDBOX } from '../src/core/preview-engine.js';

describe('preview-engine (original rewriting)', () => {
  it('resolves relative paths against the current file', () => {
    expect(resolveRelativePath('pages/home.html', '../css/style.css')).toBe('css/style.css');
    expect(resolveRelativePath('index.html', 'data/products.json')).toBe('data/products.json');
    expect(resolveRelativePath('index.html', 'https://cdn.example.com/x.js')).toBeNull();
    expect(resolveRelativePath('index.html', '#anchor')).toBeNull();
  });
  it('rewrites html src/href and injects the shim', () => {
    const out = rewriteHtmlContent('<head></head><body><link href="css/a.css"><img src="img/p.png"></body>', 7, 'index.html');
    expect(out).toContain('/api/preview?pid=7&file=css%2Fa.css');
    expect(out).toContain('/api/preview?pid=7&file=img%2Fp.png');
    expect(out).toContain('preview.local');
  });
  it('rewrites css url() against the css folder', () => {
    const out = rewriteCssContent('body{background:url(../img/bg.png)}', 3, 'css/style.css');
    expect(out).toContain('file=img%2Fbg.png');
  });
  it('keeps the sandbox without same-origin and builds canonical urls', () => {
    expect(PREVIEW_SANDBOX).not.toContain('allow-same-origin');
    expect(buildPreviewUrl('/api/preview', 5, 'js/app.js')).toBe('/api/preview?pid=5&file=js%2Fapp.js');
  });
});
