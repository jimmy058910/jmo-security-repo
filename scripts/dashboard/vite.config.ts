import { readFileSync, readdirSync } from 'node:fs'
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react-swc'
import { viteSingleFile } from 'vite-plugin-singlefile'
import { visualizer } from 'rollup-plugin-visualizer'

// build.license copies one licence file of each bundled package and leaves a NOTICE file
// out, although its text has to travel with the code. This adds each NOTICE text to its
// package's section, and stops the build when it cannot tell where one belongs.
function noticeFiles(): Plugin {
  return {
    name: 'jmo:notice-files',
    generateBundle: {
      order: 'post', // after vite wrote the notices, before viteSingleFile() takes the script out
      handler(_options, bundle) {
        const notices = bundle['THIRD_PARTY_NOTICES.md']
        if (notices?.type !== 'asset') return this.error('THIRD_PARTY_NOTICES.md is not in the bundle')
        const roots = new Set<string>()
        for (const item of Object.values(bundle)) {
          for (const id of item.type === 'chunk' ? item.moduleIds : []) {
            const root = /^[^\0].*\/node_modules\/(?:@[^/]+\/)?[^/]+(?=\/)/.exec(id)?.[0]
            if (root) roots.add(root)
          }
        }
        if (roots.size === 0) this.error('no bundled package found, so no NOTICE file can be looked for')
        const sections = Buffer.from(notices.source).toString('utf-8').split(/(?=\n## \S+ - )/)
        const done = new Set<string>()
        for (const root of [...roots].sort()) {
          const files = readdirSync(root, { withFileTypes: true })
            .filter(entry => /^notice/i.test(entry.name) && !entry.isDirectory())
            .map(entry => entry.name)
            .sort()
          if (files.length === 0) continue
          const { name, version } = JSON.parse(readFileSync(`${root}/package.json`, 'utf-8'))
          const heading = `\n## ${name} - ${version}`
          if (done.has(heading)) continue // one version installed twice has one section
          done.add(heading)
          const at = sections.findIndex(s => s.startsWith(`${heading} (`) || s.startsWith(`${heading}\n`))
          if (at < 0) this.error(`${name} ${version} has ${files.join(', ')} and no heading in THIRD_PARTY_NOTICES.md`)
          for (const file of files) sections[at] += `\n${readFileSync(`${root}/${file}`, 'utf-8').trim()}\n`
        }
        notices.source = sections.join('')
      }
    }
  }
}

export default defineConfig({
  plugins: [
    react(),
    noticeFiles(),
    viteSingleFile({
      // Inline all CSS/JS/fonts
      removeViteModuleLoader: true
    }),
    // Bundle analyzer (Phase 5.4)
    visualizer({
      filename: 'dist/stats.html',
      open: false,
      gzipSize: true,
      brotliSize: true,
    })
  ],
  build: {
    // The licences of the packages bundled into index.html, written beside it
    // and shipped with it (#1830). Committed, and checked by CI like the bundle.
    license: { fileName: 'THIRD_PARTY_NOTICES.md' },
    target: 'esnext',
    assetsInlineLimit: 100000000, // Inline everything (100MB limit)
    chunkSizeWarningLimit: 100000000,
    cssCodeSplit: false,
    reportCompressedSize: false,
    rollupOptions: {
      output: {
        inlineDynamicImports: true,
        manualChunks: undefined // Disable code splitting for single file
      }
    }
  },
  resolve: {
    alias: {
      '@': '/src'
    }
  }
})
