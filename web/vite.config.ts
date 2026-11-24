import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@neoui/react': `${root}vendor/neoui/packages/react/src/index.ts`,
      '@neoui/tokens': `${root}vendor/neoui/packages/tokens/src/index.ts`,
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
