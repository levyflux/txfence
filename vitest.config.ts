import { defineConfig } from 'vitest/config'

// examples/integrations has its own package and tests (npm test there).
export default defineConfig({ test: { include: ['test/**/*.test.ts'] } })
