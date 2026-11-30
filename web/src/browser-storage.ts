// Browser storage is not always reachable. Private and hardened browsing modes
// expose `localStorage` and `sessionStorage` but throw on access, an exhausted
// quota throws on write, and a non-browser runtime may not define them at all.
// A preference or tab view selection is never worth failing the surface that
// reads it, so every access goes through these helpers and a blocked store
// simply reads back as "nothing saved".

export const TAB_VIEW_STATE_PREFIX = 'oboard.tab-view.'
export const SETTINGS_LOCATION_KEY = 'oboard.settings.location'

function storage(): Storage | null {
  try {
    return globalThis.localStorage ?? null
  } catch {
    return null
  }
}

function sessionStore(): Storage | null {
  try {
    return globalThis.sessionStorage ?? null
  } catch {
    return null
  }
}

export function readStoredValue(key: string): string | null {
  try {
    return storage()?.getItem(key) ?? null
  } catch {
    return null
  }
}

export function writeStoredValue(key: string, value: string) {
  try {
    storage()?.setItem(key, value)
  } catch {
    // The value still applies for this session.
  }
}

export function removeStoredValue(key: string) {
  try {
    storage()?.removeItem(key)
  } catch {
    // Nothing to clean up when the store is unreachable.
  }
}

export function readStoredJSON<T>(key: string, fallback: T): T {
  const raw = readStoredValue(key)
  if (raw === null) return fallback
  try {
    const value = JSON.parse(raw)
    return value === null || value === undefined ? fallback : (value as T)
  } catch {
    return fallback
  }
}

export function writeStoredJSON(key: string, value: unknown) {
  try {
    writeStoredValue(key, JSON.stringify(value))
  } catch {
    // A value that cannot be serialised is not worth failing the caller over.
  }
}

export function readSessionValue(key: string): string | null {
  try {
    return sessionStore()?.getItem(key) ?? null
  } catch {
    return null
  }
}

export function writeSessionValue(key: string, value: string) {
  try {
    sessionStore()?.setItem(key, value)
  } catch {
    // The value still applies for this render.
  }
}

export function removeSessionValue(key: string) {
  try {
    sessionStore()?.removeItem(key)
  } catch {
    // Nothing to clean up when the store is unreachable.
  }
}

export function readSessionJSON<T>(key: string, fallback: T): T {
  const raw = readSessionValue(key)
  if (raw === null) return fallback
  try {
    const value = JSON.parse(raw)
    return value === null || value === undefined ? fallback : (value as T)
  } catch {
    return fallback
  }
}

export function writeSessionJSON(key: string, value: unknown) {
  try {
    writeSessionValue(key, JSON.stringify(value))
  } catch {
    // A value that cannot be serialised is not worth failing the caller over.
  }
}

export function readTabViewNumber(key: string): number {
  const raw = readSessionValue(`${TAB_VIEW_STATE_PREFIX}${key}`)
  if (!raw) return 0
  const parsed = Number(raw)
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 0
}

export function writeTabViewNumber(key: string, value: number) {
  const fullKey = `${TAB_VIEW_STATE_PREFIX}${key}`
  if (Number.isSafeInteger(value) && value > 0) writeSessionValue(fullKey, String(value))
  else removeSessionValue(fullKey)
}

export function readTabViewOption<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  const raw = readSessionValue(`${TAB_VIEW_STATE_PREFIX}${key}`)
  return raw !== null && (allowed as readonly string[]).includes(raw) ? (raw as T) : fallback
}

export function writeTabViewOption(key: string, value: string) {
  writeSessionValue(`${TAB_VIEW_STATE_PREFIX}${key}`, value)
}

export function clearTabViewState() {
  try {
    const store = sessionStore()
    if (!store) return
    const keys: string[] = []
    for (let i = 0; i < store.length; i++) {
      const key = store.key(i)
      if (key && (key.startsWith(TAB_VIEW_STATE_PREFIX) || key === SETTINGS_LOCATION_KEY)) {
        keys.push(key)
      }
    }
    for (const key of keys) store.removeItem(key)
  } catch {
    // Nothing to clean up when the store is unreachable.
  }
}
