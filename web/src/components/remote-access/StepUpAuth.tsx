import React, { useState } from 'react'
import { Fingerprint } from 'lucide-react'
import { Dialog } from '../ui/dialog'
import { FormField } from '../ui/form-field'
import { getPasskeyCredential } from '../../lib/webauthn'

type RequestFn = (path: string, init?: RequestInit) => Promise<any>

type StepUpAuthProps = {
  request: RequestFn
  purpose: string
  resourceType: string
  resourceId: string | number
  autoStartPasskey?: boolean
  title: string
  warning: string
  onComplete: (token: string) => void
  onCancel: () => void
}

export function passkeyErrorMessage(error: unknown, fallback = '通行密钥验证失败') {
  const err = error as { name?: string; message?: string } | undefined
  const name = String(err?.name || '')
  const message = String(err?.message || error || '').trim()
  if (
    name === 'NotAllowedError' ||
    name === 'AbortError' ||
    /timed out or was not allowed/i.test(message) ||
    /sctn-privacy-considerations/i.test(message)
  ) {
    return '未完成通行密钥验证'
  }
  if (name === 'NotSupportedError' || name === 'SecurityError') {
    return '当前浏览器或访问方式不支持通行密钥'
  }
  if (!message) return fallback
  if (/webauthn|publickeycredential|authenticator/i.test(message) && !/[\u4e00-\u9fff]/.test(message)) {
    return fallback
  }
  return message
}

export function StepUpAuth({ request, purpose, resourceType, resourceId, autoStartPasskey = false, title, warning, onComplete, onCancel }: StepUpAuthProps) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [challenge, setChallenge] = useState<any>(null)
  const autoPasskeyAttempted = React.useRef(false)

  const begin = async () => {
    if (busy) return
    setBusy('begin')
    setError('')
    try {
      const result = await request('/auth/step-up/begin', {
        method: 'POST',
        body: JSON.stringify({ purpose, resource: { type: resourceType, id: resourceId } }),
      })
      setChallenge(result)
    } catch (item: any) {
      setError(item?.message || '无法开始重新认证')
    } finally {
      setBusy('')
    }
  }

  React.useEffect(() => { void begin() }, [])

  const finishPassword = async (event: React.FormEvent) => {
    event.preventDefault()
    if (!challenge?.challenge_id || busy) return
    setBusy('password')
    setError('')
    try {
      const result = await request('/auth/step-up/password', {
        method: 'POST',
        body: JSON.stringify({ challenge_id: challenge.challenge_id, password }),
      })
      onComplete(result.step_up_token)
    } catch (item: any) {
      setError(item?.message || '密码验证失败')
    } finally {
      setBusy('')
    }
  }

  const finishPasskey = async () => {
    if (!challenge?.challenge_id || !challenge.passkey || busy) return
    setBusy('passkey')
    setError('')
    try {
      const credential = await getPasskeyCredential(challenge.passkey)
      const result = await request('/auth/step-up/passkey/finish', {
        method: 'POST',
        body: JSON.stringify({ challenge_id: challenge.challenge_id, credential }),
      })
      onComplete(result.step_up_token)
    } catch (item: any) {
      setError(passkeyErrorMessage(item, '通行密钥验证失败'))
    } finally {
      setBusy('')
    }
  }

  React.useEffect(() => {
    if (!autoStartPasskey || autoPasskeyAttempted.current || busy || !challenge?.passkey_available || !challenge.passkey) return
    autoPasskeyAttempted.current = true
    void finishPasskey()
  }, [autoStartPasskey, busy, challenge])

  return (
    <Dialog isOpen onClose={onCancel} title={title} size="sm">
      <p className="text-pretty text-sm text-muted-foreground">{warning}</p>
      {error ? <p className="mt-3 min-w-0 text-pretty break-words text-sm text-destructive" role="alert">{error}</p> : null}
      <form className="mt-4 flex flex-col gap-3" onSubmit={event => void finishPassword(event)}>
        <FormField label="管理员密码">
          <input type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} required />
        </FormField>
        <div className="step-up-actions">
          <button type="button" className="ghost" onClick={onCancel} disabled={Boolean(busy)}>取消</button>
          {challenge?.passkey_available ? (
            <button type="button" className="ghost" onClick={() => void finishPasskey()} disabled={Boolean(busy)} aria-busy={busy === 'passkey'}>
              <Fingerprint size={15} aria-hidden="true" />使用通行密钥
            </button>
          ) : null}
          <button type="submit" disabled={Boolean(busy) || !password}>{busy === 'password' ? '验证中…' : '确认'}</button>
        </div>
      </form>
    </Dialog>
  )
}
