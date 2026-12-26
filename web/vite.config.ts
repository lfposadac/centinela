import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// base relativa: la consola se publica en GitHub Pages bajo /centinela/.
export default defineConfig({
  base: './',
  build: { assetsInlineLimit: 0 },
  plugins: [react()],
  test: { environment: 'node', include: ['src/**/*.test.ts'] },
})
