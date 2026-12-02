import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { brotliCompressSync, constants as zlibConstants, gzipSync } from 'node:zlib'

const PRECOMPRESS_MIN_BYTES = 1024
const PRECOMPRESS_EXTENSIONS = new Set(['.js', '.mjs', '.css', '.svg', '.json', '.wasm'])

function walkFiles(dir: string): string[] {
  const results: string[] = []
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry)
    const st = statSync(full)
    if (st.isDirectory()) {
      results.push(...walkFiles(full))
    } else if (st.isFile()) {
      results.push(full)
    }
  }
  return results
}

function precompressAssetsPlugin(): Plugin {
  let outDir = 'dist'
  return {
    name: 'oboard-precompress-assets',
    apply: 'build',
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir)
    },
    closeBundle() {
      for (const file of walkFiles(outDir)) {
        const ext = path.extname(file).toLowerCase()
        if (!PRECOMPRESS_EXTENSIONS.has(ext)) continue
        const raw = readFileSync(file)
        if (raw.length < PRECOMPRESS_MIN_BYTES) continue
        const br = brotliCompressSync(raw, {
          params: {
            [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
            [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
          },
        })
        if (br.length < raw.length) {
          writeFileSync(`${file}.br`, br)
        }
        const gz = gzipSync(raw, { level: 9 })
        if (gz.length < raw.length) {
          writeFileSync(`${file}.gz`, gz)
        }
      }
    },
  }
}

export default defineConfig({
  base: './',
  cacheDir: process.env.OBOARD_WEB_CACHE_DIR || '../../.cache/vite',
  plugins: [react(), precompressAssetsPlugin()],
  build: {
    rolldownOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return
          if (id.includes('/react/') || id.includes('/react-dom/') || id.includes('/scheduler/')) return 'react'
          if (id.includes('/@xterm/')) return 'terminal'
          if (id.includes('/motion/') || id.includes('/motion-dom/') || id.includes('/motion-utils/') || id.includes('/framer-motion/')) return 'motion'
          if (id.includes('/lucide-react/')) return 'icons'
        }
      }
    }
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:2787'
    }
  },
  test: {
    setupFiles: ['./vitest.setup.ts']
  }
})
