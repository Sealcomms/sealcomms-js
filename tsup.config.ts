import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      core: 'src/core/index.ts',
      bff: 'src/bff/index.ts',
      'service-worker': 'src/service-worker/index.ts'
    },
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: true,
    clean: true,
    target: 'es2022',
    splitting: true,
    treeshake: true
  },
  {
    // Self-contained script hosts serve at /sealcomms-download-sw.js.
    entry: { 'sealcomms-download-sw': 'src/service-worker/sw-entry.ts' },
    format: ['iife'],
    outExtension: () => ({ js: '.js' }),
    platform: 'browser',
    target: 'es2022',
    noExternal: [/.*/],
    minify: true,
    sourcemap: false,
    clean: false
  }
]);
