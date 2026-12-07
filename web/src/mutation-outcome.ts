// Whether a failed mutation is known not to have happened.
//
// A 4xx is that answer: the request was refused before it changed anything. A
// 5xx, a 408, or no response at all is not - the write may have committed and
// the answer got lost on the way back. Telling the operator such a request
// "failed" invites them to repeat an operation that may already have landed,
// which for a token rotation or a queued task is not a harmless retry.
export function isIndeterminateMutationFailure(error: unknown): boolean {
  if (isUnknownMutationOutcome(error)) return true
  const status = Number((error as { status?: unknown } | null)?.status || 0)
  return !(status >= 400 && status < 500 && status !== 408)
}

export const unknownMutationPrefix = '提交结果未知'
const unknownMutationGuidance = '请核对当前状态与操作记录，确认前不要重复提交'

// markIndeterminateMutation rewrites the message an indeterminate failure
// carries, keeping the original reason inside it so message matching elsewhere
// still works, and flags the error so a caller that knows better can react.
export function markIndeterminateMutation<T>(error: T): T {
  if (!isIndeterminateMutationFailure(error) || !error || typeof error !== 'object' || !Object.isExtensible(error)) return error
  const target = error as T & { message?: string; unknownOutcome?: boolean; originalMessage?: string }
  if (target.unknownOutcome) return error
  target.unknownOutcome = true
  const reason = String(target.message || '').trim()
  target.originalMessage = reason
  target.message = reason
    ? `${unknownMutationPrefix}：${reason}。${unknownMutationGuidance}`
    : `${unknownMutationPrefix}，${unknownMutationGuidance}`
  return error
}

export function unwrapIndeterminateReason(error: unknown): string {
  if (error && typeof error === 'object') {
    const record = error as { originalMessage?: unknown; message?: unknown }
    if (typeof record.originalMessage === 'string') return record.originalMessage
    if (typeof record.message === 'string') {
      const msg = record.message.trim()
      const prefix = `${unknownMutationPrefix}：`
      const suffix = `。${unknownMutationGuidance}`
      if (msg.startsWith(prefix) && msg.endsWith(suffix)) {
        return msg.slice(prefix.length, msg.length - suffix.length).trim()
      }
      if (msg === `${unknownMutationPrefix}，${unknownMutationGuidance}`) return ''
      return msg
    }
  }
  return String(error ?? '')
}

export function isUnknownMutationOutcome(error: unknown): boolean {
  return Boolean((error as { unknownOutcome?: boolean } | null)?.unknownOutcome)
}
