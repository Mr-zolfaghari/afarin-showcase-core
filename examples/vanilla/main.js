/** Independent vanilla-JS UI wired to the headless core — intentionally unstyled. */
import { HttpShowcaseApiClient, ShowcaseStore, describePreview } from '../../dist/src/index.js';

const store = new ShowcaseStore(new HttpShowcaseApiClient(''));
const list = document.querySelector('#products');
const frame = document.querySelector('#preview');
const fileInput = document.querySelector('#file');
const report = document.querySelector('#report');

store.subscribe((state) => {
  list.innerHTML = state.products.map((p) => `<li><button data-id="${p.id}">${p.title} — ${p.status}</button></li>`).join('');
  list.querySelectorAll('button').forEach((b) => b.addEventListener('click', () => {
    const d = describePreview('/api/preview', Number(b.dataset.id));
    frame.src = d.url;
    frame.setAttribute('sandbox', d.sandbox);
    frame.setAttribute('referrerpolicy', d.referrerPolicy);
  }));
  if (state.upload) {
    report.textContent = JSON.stringify({ threats: state.upload.threats, warnings: state.upload.warnings }, null, 2);
  }
});

fileInput.addEventListener('change', async () => {
  const file = fileInput.files[0];
  if (!file) return;
  await store.processFile(file);
  if (!store.getState().upload.threats.length) {
    await store.publish({ title: file.name.replace(/\.(zip|html?|mhtml|mht)$/i, ''), status: 'published' });
  }
});

store.loadAll();
