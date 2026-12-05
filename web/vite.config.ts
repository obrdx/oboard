import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import { readdir, readFile, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { promisify } from 'node:util'
import { brotliCompress as brotliCompressCb, constants as zlibConstants, gzip as gzipCb } from 'node:zlib'

const brotliCompress = promisify(brotliCompressCb)
const gzip = promisify(gzipCb)

const PRECOMPRESS_MIN_BYTES = 1024
const PRECOMPRESS_EXTENSIONS = new Set(['.js', '.mjs', '.css', '.svg', '.json', '.wasm'])

async function walkFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true })
  const results: string[] = []
  for (const entry of entries) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      results.push(...await walkFiles(full))
    } else if (entry.isFile()) {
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
    async closeBundle() {
      const files = (await walkFiles(outDir)).filter(file => PRECOMPRESS_EXTENSIONS.has(path.extname(file).toLowerCase()))
      const concurrency = 6
      let cursor = 0
      const worker = async () => {
        while (cursor < files.length) {
          const file = files[cursor++]
          const raw = await readFile(file)
          if (raw.length < PRECOMPRESS_MIN_BYTES) continue
          const [br, gz] = await Promise.all([
            brotliCompress(raw, {
              params: {
                [zlibConstants.BROTLI_PARAM_QUALITY]: 11,
                [zlibConstants.BROTLI_PARAM_MODE]: zlibConstants.BROTLI_MODE_TEXT,
              },
            }),
            gzip(raw, { level: 9 }),
          ])
          const writes: Promise<void>[] = []
          if (br.length < raw.length) writes.push(writeFile(`${file}.br`, br))
          if (gz.length < raw.length) writes.push(writeFile(`${file}.gz`, gz))
          if (writes.length) await Promise.all(writes)
        }
      }
      await Promise.all(Array.from({ length: Math.min(concurrency, files.length) }, () => worker()))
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
