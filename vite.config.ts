import { defineConfig } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'stream-ward-python-kit.zip', prefix: 'stream-ward-python-kit' }),
  ],
  base: '/crypto-lab-stream-ward/',
  build: { target: 'es2022' },
  test: {
    // Colocated unit tests only — keeps the Playwright specs in e2e/ out of the Vitest run.
    include: ['src/**/*.test.ts'],
    environment: 'node',
  },
})
