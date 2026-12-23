import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { ArrowRight } from 'lucide-react'
import { Logo } from './Logo'
import { Intro } from './Intro'
import { offline } from './data'
import './session.css'

type Access = { expires: number }
type Actions = { expired: () => void; signOut: () => void }
export function Session({ children }: { children: (actions: Actions) => ReactNode }) {
  const [access, setAccess] = useState<Access | null>(null)
  const [busy, setBusy] = useState(!offline)
  const [error, setError] = useState('')
  const [code, setCode] = useState('')
  // A restored session uses the launch intro once. Only a new login starts a second one.
  const [intro, setIntro] = useState<'launch' | 'dashboard' | null>('launch')
  const finishIntro = useCallback(() => setIntro(null), [])
  const signingOut = useRef(false)
  const expired = useCallback(() => {
    setAccess(null)
    setCode('')
    setIntro(null)
    setError(signingOut.current ? '' : 'Session ended. Enter the latest code to sign in again.')
  }, [])

  useEffect(() => {
    if (offline) return
    const controller = new AbortController()
    fetch('/api/session', { signal: controller.signal })
      .then(async res => {
        if (res.ok) setAccess(await res.json())
        else if (res.status !== 401) setError('Could not verify the session. Try again.')
      })
      .catch(() => { if (!controller.signal.aborted) setError('Local service unavailable.') })
      .finally(() => { if (!controller.signal.aborted) setBusy(false) })
    return () => controller.abort()
  }, [])

  useEffect(() => {
    if (!access) return
    const timer = window.setTimeout(expired, Math.max(0, access.expires - Date.now()))
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted) location.reload()
    }
    window.addEventListener('pageshow', restore)
    return () => {
      clearTimeout(timer)
      window.removeEventListener('pageshow', restore)
    }
  }, [access, expired])

  async function signOut() {
    signingOut.current = true
    setBusy(true)
    setAccess(null)
    try {
      const res = await fetch('/api/logout', { method: 'POST' })
      if (!res.ok) throw Error()
      setError('')
      location.hash = ''
    } catch {
      setError('Sign-out could not be confirmed. Stop the local server to end the session.')
    } finally {
      setBusy(false)
      signingOut.current = false
    }
  }

  async function signIn() {
    if (!code.trim() || busy) return
    setBusy(true)
    setError('')
    try {
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: code.trim() }),
      })
      if (res.ok) {
        setAccess(await res.json())
        setIntro('dashboard')
      } else if (res.status === 429) setError('Too many attempts. Try again in a minute.')
      else if (res.status === 401) setError('Invalid or used code. Enter the latest code from the terminal.')
      else throw Error()
    } catch {
      setError('Sign-in unavailable. Check that QuellHawk is running.')
    } finally {
      setBusy(false)
      setCode('')
    }
  }

  const page = offline || access ? children({ expired, signOut }) : (
    <main className="gn-access">
      <form onSubmit={event => { event.preventDefault(); signIn() }}>
        <div className="gn-name"><Logo full /></div>
        <h1>Sign in to QuellHawk</h1>
        <p>Copy the latest one-time code from the terminal where you started QuellHawk.</p>
        <label>
          Sign-in code
          <input type="password" autoComplete="one-time-code" autoCapitalize="off"
            spellCheck={false} required maxLength={64} value={code}
            onChange={e => setCode(e.target.value)} placeholder="Paste your code" />
        </label>
        {error && <p role="alert">{error}</p>}
        <button disabled={busy || !code.trim()}>{busy ? 'Checking…' : 'Sign in'} <ArrowRight size={16} /></button>
        <small>QuellHawk Enterprise · Local analyst</small>
      </form>
    </main>
  )
  return (
    <>
      {intro && <Intro phase={intro} onFinish={finishIntro} />}
      {page}
    </>
  )
}
