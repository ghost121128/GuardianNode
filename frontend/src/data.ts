import { useEffect, useState } from 'react'
import type { Alert, Snapshot, Status } from './types'
declare global {
  interface Window {
    __GN_SAMPLE__?: Snapshot
  }
}
export const offline = location.protocol === 'file:' && !!window.__GN_SAMPLE__

export function useData(expired: () => void) {
  const [data, setData] = useState<Snapshot | undefined>(offline ? window.__GN_SAMPLE__ : undefined)
  const [disconnected, setDisconnected] = useState(false)
  useEffect(() => {
    if (offline) return
    let closed = false,
      socket: WebSocket,
      timer: number,
      seq = 0
    async function refresh() {
      const id = ++seq
      try {
        const r = await fetch('/api/snapshot')
        if (r.status === 401 && !closed) return expired()
        if (!r.ok) throw Error()
        const next = await r.json()
        if (!closed && id === seq) {
          setData(next)
          setDisconnected(false)
        }
      } catch {
        if (!closed && id === seq) setDisconnected(true)
      }
    }
    function connect() {
      socket = new WebSocket('ws://' + location.host + '/stream')
      socket.onopen = refresh
      socket.onmessage = refresh
      socket.onclose = event => {
        if (!closed && event.code === 4001) return expired()
        if (!closed) {
          setDisconnected(true)
          refresh()
          timer = window.setTimeout(connect, 3500)
        }
      }
    }
    refresh()
    connect()
    const poll = window.setInterval(refresh, 20000)
    return () => {
      closed = true
      socket.close()
      clearTimeout(timer)
      clearInterval(poll)
    }
  }, [expired])
  async function review(alert: Alert, status: Status, reason: string) {
    const { id, revision } = alert
    if (!offline) {
      const res = await fetch('/api/alerts/' + encodeURIComponent(id), {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status, revision, reason }),
      })
      if (res.status === 401) expired()
      if (!res.ok) throw Error()
    }
    setData(prev => prev && {
      ...prev,
      alerts: prev.alerts.map(a => a.id === id && a.revision === revision
        ? { ...a, status, revision: revision + 1 }
        : a),
    })
  }
  return { data, disconnected, review }
}

export function download(filename: string, body: string, type: string) {
  const url = URL.createObjectURL(new Blob([body], { type }))
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
}
