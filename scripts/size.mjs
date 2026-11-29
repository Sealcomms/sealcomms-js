// Reports the size of the browser entry bundled with its dependencies (minified and gzipped).
import { build } from 'esbuild';
import { gzipSync } from 'node:zlib';
import { statSync } from 'node:fs';

const entries = {
  '@santosalan/sealcomms': 'dist/index.js',
  '@santosalan/sealcomms/bff': 'dist/bff.js',
  '@santosalan/sealcomms/service-worker': 'dist/service-worker.js'
};
const kb = (n) => `${(n / 1024).toFixed(1)} KiB`;
for (const [name, file] of Object.entries(entries)) {
  const out = await build({ entryPoints: [file], bundle: true, minify: true, format: 'esm', platform: 'browser', write: false, logLevel: 'silent' });
  const code = out.outputFiles[0].contents;
  console.log(`${name}: dist ${kb(statSync(file).size)} (unbundled), bundled+minified ${kb(code.length)}, gzip ${kb(gzipSync(code).length)}`);
}
const sw = 'dist/sealcomms-download-sw.js';
const swCode = await import('node:fs').then((fs) => fs.readFileSync(sw));
console.log(`sealcomms-download-sw.js: minified ${kb(swCode.length)}, gzip ${kb(gzipSync(swCode).length)}`);
