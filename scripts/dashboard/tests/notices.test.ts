/**
 * @jest-environment node
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs'

// dist/index.html ships with the notices of the packages inside it. vite copies their
// licence files only; noticeFiles() in vite.config.ts adds their NOTICE files. Which
// packages have one can only be seen where they are installed, so this test is here and
// not in the Python suite.

type LockEntry = { name?: string; version?: string }

const { packages } = JSON.parse(readFileSync('package-lock.json', 'utf-8')) as {
  packages: Record<string, LockEntry>
}
const sections = readFileSync('dist/THIRD_PARTY_NOTICES.md', 'utf-8')
  .split(/\n(?=## )/)
  .slice(1)

function installedAt(name?: string, version?: string): string | undefined {
  return Object.keys(packages).find(path => {
    const entry = packages[path]
    const called = entry.name ?? path.split('node_modules/').pop()
    return called === name && entry.version === version && existsSync(`${path}/package.json`)
  })
}

test('the notices hold every NOTICE file of a bundled package, in its own section', () => {
  expect(sections.length).toBeGreaterThan(0)
  const missing: string[] = []
  for (const section of sections) {
    const heading = section.split('\n')[0]
    const [, name, version] = /^## (\S+) - (\S+)/.exec(heading) ?? []
    const root = installedAt(name, version)
    if (!name || !root) {
      missing.push(`${heading}: no such package in the lock and installed`)
      continue
    }
    for (const entry of readdirSync(root, { withFileTypes: true })) {
      if (!/^notice/i.test(entry.name) || entry.isDirectory()) continue
      const text = readFileSync(`${root}/${entry.name}`, 'utf-8').trim()
      if (!section.includes(text)) missing.push(`${name}/${entry.name}`)
    }
  }
  expect(missing).toEqual([])
})
