import { defineConfig } from 'tsup';

export default defineConfig([
  {
    entry: { 'plugin/index': 'src/plugin/index.ts' },
    format: ['esm'],
    dts: true,
    clean: true,
    target: 'node18',
    outDir: 'dist',
  },
  {
    entry: { 'agent/index': 'src/agent/index.ts' },
    format: ['esm'],
    dts: false,
    target: 'node18',
    outDir: 'dist',
  },
]);
