export function passkeyAvailable() {
  return window.isSecureContext && 'PublicKeyCredential' in window && Boolean(navigator.credentials)
}

export function base64URLToBytes(value: string) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4)
  const binary = window.atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index)
  return bytes
}

export function bytesToBase64URL(value: ArrayBuffer | ArrayBufferView | null) {
  if (!value) return ''
  const bytes = value instanceof ArrayBuffer
    ? new Uint8Array(value)
    : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 0x8000, bytes.length)))
  }
  return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function decodePasskeyCreationOptions(options: any): PublicKeyCredentialCreationOptions {
  return {
    ...options,
    challenge: base64URLToBytes(options.challenge),
    user: { ...options.user, id: base64URLToBytes(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((credential: any) => ({ ...credential, id: base64URLToBytes(credential.id) })),
  }
}

export function decodePasskeyRequestOptions(options: any): PublicKeyCredentialRequestOptions {
  return {
    ...options,
    challenge: base64URLToBytes(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((credential: any) => ({ ...credential, id: base64URLToBytes(credential.id) })),
  }
}

export function passkeyCredentialJSON(credential: PublicKeyCredential) {
  const response: any = credential.response
  const payload: any = {
    id: credential.id,
    rawId: bytesToBase64URL(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment || undefined,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bytesToBase64URL(response.clientDataJSON),
    },
  }
  if (response.attestationObject) {
    payload.response.attestationObject = bytesToBase64URL(response.attestationObject)
    payload.response.authenticatorData = typeof response.getAuthenticatorData === 'function' ? bytesToBase64URL(response.getAuthenticatorData()) : undefined
    payload.response.publicKey = typeof response.getPublicKey === 'function' ? bytesToBase64URL(response.getPublicKey()) : undefined
    payload.response.publicKeyAlgorithm = typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : 0
    payload.response.transports = typeof response.getTransports === 'function' ? response.getTransports() : []
  } else {
    payload.response.authenticatorData = bytesToBase64URL(response.authenticatorData)
    payload.response.signature = bytesToBase64URL(response.signature)
    payload.response.userHandle = response.userHandle ? bytesToBase64URL(response.userHandle) : undefined
  }
  return payload
}

export async function createPasskeyCredential(options: any) {
  if (!passkeyAvailable()) throw new Error('当前浏览器或访问方式不支持通行密钥')
  const credential = await navigator.credentials.create({ publicKey: decodePasskeyCreationOptions(options.publicKey) }) as PublicKeyCredential | null
  if (!credential) throw new Error('没有创建通行密钥')
  return passkeyCredentialJSON(credential)
}

export async function getPasskeyCredential(options: any) {
  if (!passkeyAvailable()) throw new Error('当前浏览器或访问方式不支持通行密钥')
  const credential = await navigator.credentials.get({ publicKey: decodePasskeyRequestOptions(options.publicKey) }) as PublicKeyCredential | null
  if (!credential) throw new Error('没有选择通行密钥')
  return passkeyCredentialJSON(credential)
}
