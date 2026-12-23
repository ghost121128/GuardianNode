import { randomBytes, timingSafeEqual } from 'node:crypto'
import { rateLimit } from 'express-rate-limit'

// Single-workspace development sign-in. The terminal is the local trust boundary.
export function localSessions(server, ws, { onCode, lifetime = 8 * 60 * 60 * 1000 }) {
  const sessions = new Map()
  const settings = { httpOnly: true, sameSite: 'strict', path: '/' }
  const name = () => 'gn_session_' + server.address().port
  let code

  function rotate() {
    code = randomBytes(16).toString('base64url')
    onCode(code)
  }
  server.on('listening', rotate)
  function revoke(id) {
    const session = sessions.get(id)
    if (!session) return
    clearTimeout(session.timer)
    sessions.delete(id)
    for (const client of ws.clients) {
      if (client.session === session) client.close(4001, 'Signed out')
    }
  }
  function current(req) {
    const prefix = name() + '='
    const id = req.headers.cookie?.split(/;\s*/).find(c => c.startsWith(prefix))?.slice(prefix.length)
    const session = sessions.get(id)
    if (session && session.expires <= Date.now()) {
      revoke(id)
      return undefined
    }
    return session
  }
  function install(app) {
    app.post('/api/login', rateLimit({
      windowMs: 60_000, limit: 10, skipSuccessfulRequests: true,
      standardHeaders: true, legacyHeaders: false,
    }), (req, res) => {
      const input = req.body?.code
      if (typeof input !== 'string' || !/^[\w-]{22}$/.test(input) ||
          !timingSafeEqual(Buffer.from(input), Buffer.from(code))) {
        return res.status(401).json({ error: 'Use the latest code printed in the server terminal.' })
      }
      const previous = current(req)
      if (previous) revoke(previous.id)
      const id = randomBytes(32).toString('base64url')
      const expires = Date.now() + lifetime
      const timer = setTimeout(() => revoke(id), lifetime)
      timer.unref()
      sessions.set(id, { id, expires, timer, role: 'analyst' })
      rotate()
      res.cookie(name(), id, { ...settings, maxAge: lifetime }).json({ expires })
    })
    app.post('/api/logout', (req, res) => {
      const session = current(req)
      if (session) revoke(session.id)
      res.clearCookie(name(), settings).sendStatus(204)
    })
    app.use('/api', (req, res, next) => {
      const session = current(req)
      if (!session) return res.status(401).json({ error: 'Sign in required' })
      res.locals.session = session
      next()
    })
    app.get('/api/session', (_, res) => {
      const { role, expires } = res.locals.session
      res.json({ role, expires })
    })
  }
  function stop() {
    for (const id of sessions.keys()) revoke(id)
  }
  return { current, install, stop }
}
