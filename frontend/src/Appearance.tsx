import { useLayoutEffect, useSyncExternalStore } from 'react'
import { Monitor, Moon, Sun } from 'lucide-react'
import type { Preferences } from './types'

const modes = [
  { id: 'light', label: 'Light', Icon: Sun },
  { id: 'dark', label: 'Dark', Icon: Moon },
  { id: 'system', label: 'System', Icon: Monitor },
] as const
type Theme = Preferences['theme']
const media = window.matchMedia('(prefers-color-scheme: light)')
function subscribe(listener: () => void) {
  if (!media.addEventListener) {
    media.addListener(listener)
    return () => media.removeListener(listener)
  }
  media.addEventListener('change', listener)
  return () => media.removeEventListener('change', listener)
}

export function useAppearance(preference: Theme) {
  const prefersLight = useSyncExternalStore(subscribe, () => media.matches)
  const light = preference === 'system' ? prefersLight : preference === 'light'
  useLayoutEffect(() => {
    document.documentElement.dataset.theme = light ? 'light' : 'dark'
    document
      .querySelector('meta[name="theme-color"]')
      ?.setAttribute('content', light ? '#f5f6f8' : '#0e1116')
  }, [light])
  return light
}

export function AppearanceSelector({ theme, select }: { theme: Theme; select: (value: Theme) => void }) {
  return (
    <fieldset className="appearance">
      <legend>Appearance</legend>
      <div className="mode-picker">
        {modes.map(({ id, label, Icon }) => (
          <label key={id}>
            <input type="radio" name="appearance" checked={theme === id} onChange={() => select(id)} />
            <span>
              <Icon size={16} />
              {label}
            </span>
          </label>
        ))}
      </div>
      <small>System follows your device’s light or dark setting.</small>
    </fieldset>
  )
}

export function QuickTheme({ light, select }: { light: boolean; select: (value: Theme) => void }) {
  const Icon = light ? Moon : Sun
  const next = light ? 'dark' : 'light'
  const name = 'Switch to ' + next + ' mode'
  return (
    <button className="icon quick-theme" onClick={() => select(next)} title={name} aria-label={name}>
      <Icon size={18} />
    </button>
  )
}
