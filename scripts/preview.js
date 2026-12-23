import { readFileSync, writeFileSync } from 'node:fs'
import { Engine, startSensor } from '../backend/engine.js'

const engine = new Engine('demo', 'preview', {
  name: 'Memory',
  write: () => {},
  reviews: () => new Map(),
})
await engine.load()
await startSensor(engine, ['--once'], () => {}).done
const read = (file) => readFileSync('frontend/dist/' + file, 'utf8')
const sample = JSON.stringify(engine.snapshot()).replaceAll('<', '\\u003c')
const notices = readFileSync('docs/third-party-notices.txt', 'utf8')
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
const artwork = readFileSync('frontend/dist/quellhawk.png').toString('base64')
const html = read('index.html')
  .replace('href="/quellhawk.png"', 'href="data:image/png;base64,' + artwork + '"')
  .replace(/<script [^>]*src="[^"]*app.js"[^>]*><\/script>/, '')
  .replace(/<link [^>]*href="[^"]*index.css"[^>]*>/, () => '<style>' + read('index.css') + '</style>')
  .replace(
    '</body>',
    () =>
      '<script>window.__GN_SAMPLE__=' +
      sample +
      '</script><script type="module">' +
      read('app.js').replace(/<\/script/gi, '<\\/script') +
      '</script><template id="third-party-notices"><pre>' +
      notices +
      '</pre></template></body>'
  )
writeFileSync(process.argv[2] || 'QuellHawk Preview.html', html)
