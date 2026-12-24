import React from 'react'

import { FormField } from '../ui/form-field'
import { NumericInput } from '../ui/numeric-input'
import {
  inboundPortHint,
  nextAvailableInboundPort,
  randomAvailableInboundPort,
  serverPublicPortPool,
  type InboundPortData,
  type InboundPortDisplayMode,
  type InboundPortSelectionMode,
} from './inbound-port'
import type { Protocol, Server } from './types'

export function InboundPortField({
  value,
  portMode,
  server,
  data,
  protocol,
  fallbackPort,
  excludeInboundID = 0,
  onChange,
  random,
}: {
  value: number
  portMode: InboundPortDisplayMode
  server: Pick<Server, 'id' | 'port_range_start' | 'port_range_end'> | undefined
  data: InboundPortData | null | undefined
  protocol: Protocol
  fallbackPort: number
  excludeInboundID?: number
  onChange: (port: number, mode: InboundPortSelectionMode) => void
  random?: () => number
}) {
  const placeholder = String(server ? serverPublicPortPool(server).start : fallbackPort)
  const chooseSequentialPort = () => {
    onChange(nextAvailableInboundPort(data, server, fallbackPort, excludeInboundID), 'auto')
  }
  const chooseRandomPort = () => {
    onChange(
      randomAvailableInboundPort(data, server, {
        fallbackPort,
        excludeInboundID,
        avoidPort: value,
        random,
      }),
      'random',
    )
  }

  return (
    <FormField label="监听端口" required hint={inboundPortHint({ portMode, server, port: value, protocol })}>
      <div className="inline-field-action">
        <NumericInput
          value={value}
          onValueChange={next => onChange(next || 0, 'manual')}
          max={65535}
          placeholder={placeholder}
          aria-label="监听端口"
          enterKeyHint="done"
        />
        <button type="button" className="ghost" onClick={chooseSequentialPort} title="按端口池顺序选择空闲端口">
          顺序
        </button>
        <button type="button" className="ghost" onClick={chooseRandomPort} title="从端口池随机选择空闲端口">
          随机
        </button>
      </div>
    </FormField>
  )
}
