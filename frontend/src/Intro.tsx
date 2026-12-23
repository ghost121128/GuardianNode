import { useLayoutEffect, useRef } from 'react'
import type { CSSProperties } from 'react'
import { ChevronsRight } from 'lucide-react'
import { Logo } from './Logo'
import './intro.css'

type Props = { phase: 'launch' | 'dashboard'; onFinish: () => void }

export function Intro({ phase, onFinish }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  const duration = phase === 'launch' ? 3200 : 2400

  useLayoutEffect(() => {
    const stage = dialog.current!
    const reduced = matchMedia('(prefers-reduced-motion: reduce)')
    if (reduced.matches || !stage.showModal) {
      onFinish()
      return
    }

    // Keep the form or workspace loading underneath, out of the tab order.
    stage.showModal()
    reduced.addEventListener('change', onFinish)
    // A suspended or cancelled CSS animation must never block sign-in.
    const fallback = window.setTimeout(onFinish, duration + 400)
    return () => {
      clearTimeout(fallback)
      reduced.removeEventListener('change', onFinish)
      stage.close()
    }
  }, [duration, onFinish])

  return (
    <dialog
      ref={dialog}
      className="qh-intro"
      aria-label="QuellHawk intro"
      style={{ '--qh-time': duration + 'ms' } as CSSProperties}
      onCancel={onFinish}
      onKeyDown={event => event.stopPropagation()}
      onAnimationEnd={event => {
        if (event.target === event.currentTarget) onFinish()
      }}
    >
      <div className="qh-field" aria-hidden="true">
        <div className="qh-grid" />
        <div className="qh-beam" />
        <div className="qh-wave" />
        <svg className="qh-dial" viewBox="0 0 420 420" fill="none" stroke="currentColor">
          <circle cx="210" cy="210" r="200" strokeWidth="0.6" opacity=".36" />
          <circle cx="210" cy="210" r="194" strokeWidth="4" pathLength="120" strokeDasharray=".15 .85" opacity=".5" />
          <circle cx="210" cy="210" r="194" strokeWidth="11" pathLength="24" strokeDasharray=".03 .97" />
          <circle cx="210" cy="210" r="178" pathLength="4" strokeDasharray=".88 .12" />
          <circle cx="210" cy="210" r="171" strokeWidth="2" pathLength="4" strokeDasharray=".23 .77" />
        </svg>
        <Logo full animate />
      </div>
      <button type="button" className="qh-skip" onClick={onFinish} aria-keyshortcuts="Escape">
        Skip intro <ChevronsRight size={16} />
      </button>
    </dialog>
  )
}
