import express from 'express'
import helmet from 'helmet'
import { rateLimit } from 'express-rate-limit'
import { createServer } from 'node:http'
import { WebSocketServer } from 'ws'
import { locations, windowData } from '../shared/metrics.js'

export function makeAPI(engine) {
  const app = express()
  const server = createServer(app)
  const ws = new WebSocketServer({ noServer: true, maxPayload: 2048 })
  const local = (req) => {
    const port = server.address()?.port
    const host = req.headers.host
    return (
      [`127.0.0.1:${port}`, `localhost:${port}`].includes(host) &&
      (!req.headers.origin || req.headers.origin === 'http://' + host)
    )
  }
  server.on('upgrade', (req, socket, head) => {
    if (req.url !== '/stream' || !local(req) || !req.headers.origin) return socket.destroy()
    ws.handleUpgrade(req, socket, head, (client) => client.on('error', () => client.terminate()))
  })
  const notify = () => {
    for (const client of ws.clients) if (client.readyState === 1) client.send('refresh')
  }
  app.disable('x-powered-by')
  app.use(
    helmet({
      strictTransportSecurity: false,
      contentSecurityPolicy: {
        directives: {
          'upgrade-insecure-requests': null,
          'font-src': ["'self'", 'data:'],
          'connect-src': ["'self'", 'ws://127.0.0.1:*', 'ws://localhost:*'],
          'frame-ancestors': ["'none'"],
          'img-src': ["'self'", 'data:'],
        },
      },
    })
  )
  app.use((req, res, next) => {
    if (!local(req)) return res.sendStatus(403)
    res.set('Cache-Control', 'no-store')
    next()
  })
  app.use(
    '/api',
    rateLimit({ windowMs: 60000, limit: 240, standardHeaders: true, legacyHeaders: false })
  )
  app.use('/api', express.json({ limit: '2kb' }))
  app.get('/api/snapshot', (_, res) => res.json(engine.snapshot()))
  app.get('/api/health', (_, res) =>
    res.json({ mode: engine.mode, health: engine.health, storage: engine.store.name })
  )
  app.patch('/api/alerts/:id', async (req, res) => {
    const status = req.body?.status
    if (!['Open', 'Reviewed'].includes(status))
      return res.status(400).json({ error: 'Invalid alert status' })
    if (!(await engine.review(req.params.id, status)))
      return res.status(404).json({ error: 'Alert not in current window' })
    res.json({ id: req.params.id, status })
    notify()
  })
  const endpoints = {
    stats: (data) => data.totals,
    'threat-feed': (data) => data.alerts,
    analytics: (data) => data.series,
    'ai-insights': (data) => ({ source: 'rules', insights: data.insights }),
    'attack-map': (data) => ({
      simulated: engine.mode === 'demo',
      locations: locations(engine.mode, data.alerts),
    }),
  }
  for (const [name, select] of Object.entries(endpoints)) {
    app.get('/api/' + name, (req, res) => {
      const minutes = Number(req.query.minutes ?? 60)
      if (![5, 15, 30, 60].includes(minutes))
        return res.status(400).json({ error: 'Use 5, 15, 30 or 60 minutes' })
      res.json(select(windowData(engine.snapshot(), minutes)))
    })
  }
  app.use(express.static('frontend/dist', { dotfiles: 'deny' }))
  app.use((error, req, res, next) => {
    const code = error.status === 400 || error.status === 413 ? error.status : 500
    res.status(code).json({ error: code === 500 ? 'Unable to process request' : 'Invalid request body' })
  })
  return {
    server,
    notify,
    stop: () => {
      for (const client of ws.clients) client.terminate()
      ws.close()
      return new Promise((resolve) => server.close(resolve))
    },
  }
}
