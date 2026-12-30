import * as React from 'react'
import { Button } from '../../components/ui/button'
import { Dialog } from '../../components/ui/dialog'
import { Select } from '../../components/ui/select'
import type { Client } from '../../components/node-workspace/types'
import { formatBytes } from '../../shared/presentation'
import './billing.css'

type Group = { group_id: number; name: string; description: string; rate_x100: number }
type Rule = { target_type: string; target_id: number; rate_x100: number; expires_at?: number }
type Decision = { rate_x100: number; source: string }
type Node = {
  key: string
  name: string
  node_type: string
  node_id: number
  supported: boolean
  default: Decision
}
type Plan = { id: number; name: string; latest_revision_id: number; lock_version: number }
type Matrix = {
  version: number
  items: Node[]
  plans: Plan[]
  matrix: Record<number, Record<string, Decision>>
  config: {
    groups: Record<number, Group>
    nodes: Record<string, { group_id: number; rate_x100: number }>
    users?: Record<number, Rule[]>
    revisions: Record<number, Rule[]>
  }
}
type Mode = 'groups' | 'nodes' | 'matrix' | 'plan' | 'user' | 'batch' | 'history'
type Props = { client: Client; mode: Mode; id?: number; keys?: string[]; onSaved?: () => void }
const titles: Record<Mode, string> = {
  groups: '计费组',
  nodes: '设置节点倍率',
  matrix: '倍率矩阵',
  plan: '套餐倍率',
  user: '个人倍率',
  batch: '批量设置倍率',
  history: '计费变更',
}
const sources: Record<string, string> = {
  default: '系统默认',
  node: '节点独立',
  group: '计费组',
  unmetered: '不可计量',
  'plan.all': '套餐统一',
  'plan.group': '套餐组规则',
  'user.all': '个人统一',
  'user.group': '个人组规则',
}
const source = (s: string) => sources[s] || (s.startsWith('plan.') ? '套餐节点规则' : '个人节点规则')
const fmt = (n: number) => n / 100 + '×'
const targetKey = (r: Rule) => r.target_type + ':' + r.target_id
export const parseRate = (s: string) => {
  if (!/^\d{1,3}(\.\d{1,2})?$/.test(s)) return 0
  const [whole, part = ''] = s.split('.')
  const n = Number(whole) * 100 + Number(part.padEnd(2, '0'))
  return n > 0 && n <= 10000 ? n : 0
}
const request = (client: Client, op: string, body: Record<string, any> = {}, readOnly = true) => {
  const routes: Record<string, [string, string]> = {
    'billing.matrix': ['GET', '/billing/matrix'],
    'billing.changes.list': ['GET', '/billing/changes'],
    'billing.usage': ['GET', '/billing/usage?user_id=' + body.user_id],
    'billing.effective': ['GET', '/billing/effective?user_id=' + body.user_id],
    'billing.preview': ['POST', '/billing/preview'],
    'billing_groups.create': ['POST', '/billing-groups'],
    'billing_groups.update': ['PATCH', '/billing-groups/' + body.group?.group_id],
    'billing_groups.archive': ['DELETE', '/billing-groups/' + body.group?.group_id],
    'billing_nodes.update': ['PATCH', '/billing-nodes'],
    'subscription_plans.billing.update': ['PUT', '/subscription-plans/' + body.plan_id + '/billing'],
    'users.billing.update': ['PUT', '/users/' + body.user_id + '/billing'],
    'users.billing.batch': ['POST', '/user-billing/batch'],
    'billing.changes.retry': ['POST', '/billing/changes/' + body.change_id + '/retry'],
  }
  const [method, path] = routes[op]
  return client.request(path, { method, readOnly, body: method === 'GET' ? undefined : JSON.stringify(body) })
}

export function BillingButton(props: Props) {
  const [open, setOpen] = React.useState(false)
  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
        {titles[props.mode]}
      </Button>
      {open && (
        <Dialog
          isOpen
          onClose={() => setOpen(false)}
          title={titles[props.mode]}
          placement="right"
          drawerSize="wide"
        >
          <BillingPanel {...props} />
        </Dialog>
      )}
    </>
  )
}

export function BillingPanel({ client, mode, id = 0, keys = [], onSaved }: Props) {
  const [data, setData] = React.useState<Matrix>()
  const [history, setHistory] = React.useState<any[]>([])
  const [usage, setUsage] = React.useState<any[]>([])
  const [live, setLive] = React.useState<{
    rules?: Rule[]; effective: Record<string, Decision>
    applied: Record<string, number>
  }>()
  const [message, setMessage] = React.useState('')
  const [error, setError] = React.useState('')
  const [busy, setBusy] = React.useState(false)
  const [tick, reload] = React.useReducer((n) => n + 1, 0)
  const [group, setGroup] = React.useState(0)
  const [name, setName] = React.useState('')
  const [description, setDescription] = React.useState('')
  const [target, setTarget] = React.useState('all:0')
  const [rate, setRate] = React.useState('1')
  const [until, setUntil] = React.useState('')
  const [reason, setReason] = React.useState('')
  const [action, setAction] = React.useState(mode === 'nodes' ? 'keep' : 'set')
  const [preview, setPreview] = React.useState<{ op: string; body: any; diff: any }>()
  const [query, setQuery] = React.useState('')
  const [planID, setPlanID] = React.useState(id)
  const [nodeGroup, setNodeGroup] = React.useState(-1)
  const [historyMode, setHistoryMode] = React.useState(mode === 'history')
  React.useEffect(() => {
    let alive = true
    Promise.all([
      request(client, 'billing.matrix'),
      historyMode ? request(client, 'billing.changes.list') : null,
      mode === 'user' ? request(client, 'billing.effective', { user_id: id }) : null,
      mode === 'user' ? request(client, 'billing.usage', { user_id: id }) : null,
    ])
      .then(([matrix, h, e, u]) => {
        if (alive) {
          setData(matrix)
          setHistory(h?.items || [])
          setLive(e)
          setUsage(u?.items || [])
        }
      })
      .catch((e) => {
        if (alive) setError(String(e.message || e))
      })
    return () => {
      alive = false
    }
  }, [client, tick, mode, id, historyMode])
  if (!data) return <p role="status">{error || '正在读取倍率…'}</p>
  const groups = Object.values(data.config.groups)
  const plan = data.plans.find((p) => p.id === planID)
  const isPlan = mode === 'plan' || mode === 'matrix'
  const rules = (isPlan ? data.config.revisions[plan?.latest_revision_id || 0] : live?.rules) || []
  const selected = data.items.filter((n) => keys.includes(n.key))
  const eligible = data.items.filter((n) =>
    isPlan ? data.matrix[planID]?.[n.key] : mode === 'user' ? live?.effective[n.key] : true,
  )
  const names: Record<string, string> = { 'all:0': '全部已授权节点' }
  groups.forEach((g) => {
    names['group:' + g.group_id] = g.name
  })
  data.items.forEach((n) => {
    names[n.key] = n.name
  })
  const price = parseRate(rate)
  const editGroup = (g?: Group) => {
    setGroup(g?.group_id || 0)
    setName(g?.name || '')
    setRate(String((g?.rate_x100 || 100) / 100))
    setDescription(g?.description || '')
  }
  const change = async (op: string, fields: any) => {
    if (!reason.trim()) {
      setError('请填写变更原因')
      return
    }
    setBusy(true)
    setError('')
    setMessage('')
    try {
      const body = { ...fields, reason, version: data.version }
      const diff = await request(client, 'billing.preview', { ...body, operation: op })
      if (diff.no_change) setMessage('倍率配置没有变化')
      else setPreview({ op, body, diff })
    } catch (e: any) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }
  const save = async () => {
    if (!preview) return
    setBusy(true)
    setError('')
    try {
      const result = await request(
        client,
        preview.op,
        { ...preview.body, fingerprint: preview.diff.fingerprint },
        false,
      )
      setMessage(
        result.delivery_error ||
          '变更 #' + result.change_id + (result.billing_confirmed ? ' 已完成' : ' 已保存，等待执行端确认'),
      )
      if (mode === 'groups') editGroup()
      setReason('')
      setPreview(undefined)
      reload()
      onSaved?.()
    } catch (e: any) {
      setError(e.message)
      setPreview(undefined)
    } finally {
      setBusy(false)
    }
  }
  const setRule = (remove?: Rule) => {
    const [kind, key] = target.split(':')
    const r: Rule = { target_type: kind, target_id: Number(key), rate_x100: price || 100 }
    if (until && !isPlan) r.expires_at = Math.floor(new Date(until).getTime() / 1000)
    if (mode === 'batch') return change('users.billing.batch', { user_group_id: id, action, rules: [r] })
    const next = rules.filter((a) => targetKey(a) !== targetKey(remove || r))
    if (!remove) next.push(r)
    if (isPlan && plan)
      return change('subscription_plans.billing.update', {
        plan_id: plan.id,
        expected_lock_version: plan.lock_version,
        base_revision_id: plan.latest_revision_id,
        rules: next,
      })
    return change('users.billing.update', { user_id: id, rules: next })
  }
  const priceField = (
    <label>
      流量倍率
      <input
        inputMode="decimal"
        value={rate}
        aria-invalid={!price}
        aria-describedby="billing-rate-hint"
        onChange={(e) => setRate(e.target.value)}
      />
      <small id="billing-rate-hint">
        {price ? '传输 10 GB 扣除 ' + price / 10 + ' GB' : '输入 0.01 至 100，最多两位小数'}
      </small>
    </label>
  )
  return (
    <div className="billing-panel" aria-busy={busy}>
      <div className="section-toolbar">
        <span className="muted">只调整套餐扣量，不改变节点授权</span>
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => {
            setPreview(undefined)
            reload()
          }}
        >
          刷新
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => {
            setPreview(undefined)
            setHistoryMode(!historyMode)
          }}
        >
          {historyMode ? '返回配置' : '变更记录'}
        </Button>
      </div>
      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
      {preview ? (
        <section className="billing-block">
          <h3>确认变更</h3>
          <p>{preview.body.reason}</p>
          <strong>
            {preview.diff.affected_users} 位用户 · {preview.diff.changed_bindings} 个授权节点 ·{' '}
            {preview.diff.affected_servers} 台服务器
          </strong>
          {Object.entries(preview.diff.sample as Record<string, Decision[]>).map(([k, v]) => (
            <div key={k}>
              用户 #{k.split('/')[0]} · {names[k.split('/')[1]]}　{fmt(v[0].rate_x100)} →{' '}
              {fmt(v[1].rate_x100)}
            </div>
          ))}
          <p className="muted">历史扣量不变。离线服务器重新连接并切换策略后生效。</p>
          <div className="section-toolbar">
            <Button disabled={busy} variant="outline" onClick={() => setPreview(undefined)}>
              返回修改
            </Button>
            <Button busy={busy} onClick={save}>
              确认保存
            </Button>
          </div>
        </section>
      ) : (
        <fieldset disabled={busy} className="billing-fields">
          <label>
            变更原因
            <input
              value={reason}
              maxLength={500}
              onChange={(e) => setReason(e.target.value)}
              placeholder="用于操作审计"
              required
            />
          </label>
          {historyMode ? (
            history.map((h) => (
              <div key={h.change_id} className="billing-block">
                <strong>
                  #{h.change_id}　{h.reason}
                </strong>
                <small>
                  {new Date(h.created_at).toLocaleString()} · {h.actor}
                </small>
                {h.waiting ? (
                  <div>
                    等待服务器 {h.waiting}　
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => change('billing.changes.retry', { change_id: h.change_id })}
                    >
                      重试下发
                    </Button>
                  </div>
                ) : (
                  <span>{h.status==='cancelled'?'执行目标已移除':'已完成'}</span>
                )}
              </div>
            ))
          ) : (
            <>
              {mode === 'groups' && (
                <>
                  <div className="billing-list">
                    {groups.map((g) => (
                      <button
                        type="button"
                        key={g.group_id}
                        className="ghost"
                        aria-pressed={group === g.group_id}
                        onClick={() => editGroup(g)}
                      >
                        {g.name} · {fmt(g.rate_x100)} ·{' '}
                        {Object.values(data.config.nodes).filter((n) => n.group_id === g.group_id).length}{' '}
                        个节点
                      </button>
                    ))}
                    <Button size="sm" variant="outline" onClick={() => editGroup()}>
                      新建组
                    </Button>
                  </div>
                  <section className="billing-block">
                    <h3>{group ? '编辑计费组' : '新建计费组'}</h3>
                    <label>
                      名称
                      <input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} />
                    </label>
                    {priceField}
                    <label>
                      备注
                      <input value={description} onChange={(e) => setDescription(e.target.value)} />
                    </label>
                    <div className="section-toolbar">
                      <Button
                        disabled={!price || !name.trim()}
                        onClick={() =>
                          change(group ? 'billing_groups.update' : 'billing_groups.create', {
                            group: { group_id: group, name, description, rate_x100: price },
                          })
                        }
                      >
                        预览保存
                      </Button>
                      {!!group && (
                        <Button
                          variant="outline"
                          onClick={() =>
                            change('billing_groups.archive', { group: { group_id: group }, confirm: true })
                          }
                        >
                          归档此组
                        </Button>
                      )}
                    </div>
                    {!!group &&
                      data.items
                        .filter((n) => data.config.nodes[n.key]?.group_id === group)
                        .map((n) => (
                          <span key={n.key}>
                            {n.name} · {fmt(n.default.rate_x100)} · {source(n.default.source)}
                          </span>
                        ))}
                  </section>
                  <small>在节点目录勾选节点后，可批量移入计费组。</small>
                </>
              )}
              {mode === 'nodes' && (
                <>
                  <p>
                    {selected.length} 个可计量节点，跳过 {keys.length - selected.length} 个不可计量节点
                  </p>
                  <label>
                    计费组
                    <Select value={nodeGroup} onChange={(e) => setNodeGroup(Number(e.target.value))}>
                      <option value={-1}>保持原组</option>
                      <option value={0}>移出计费组</option>
                      {groups.map((g) => (
                        <option key={g.group_id} value={g.group_id}>
                          {g.name} · {fmt(g.rate_x100)}
                        </option>
                      ))}
                    </Select>
                  </label>
                  <label>
                    节点独立倍率
                    <Select value={action} onChange={(e) => setAction(e.target.value)}>
                      <option value="keep">保留原倍率设置</option>
                      <option value="inherit">恢复继承</option>
                      <option value="set">指定倍率</option>
                    </Select>
                  </label>
                  {action === 'set' && priceField}
                  {selected.map((n) => (
                    <small key={n.key}>
                      {n.name} · {fmt(n.default.rate_x100)} · {source(n.default.source)}
                      {!n.supported ? ' · 执行端待升级' : ''}
                    </small>
                  ))}
                  <Button
                    disabled={!selected.length || (action === 'set' && !price)}
                    onClick={() =>
                      change('billing_nodes.update', {
                        nodes: selected.map((n) => ({
                          node_id: n.node_id,
                          node_type: n.node_type,
                          group_id: nodeGroup < 0 ? data.config.nodes[n.key]?.group_id || 0 : nodeGroup,
                          rate_x100:
                            action === 'keep'
                              ? data.config.nodes[n.key]?.rate_x100 || 0
                              : action === 'inherit'
                                ? 0
                                : price,
                        })),
                      })
                    }
                  >
                    预览调整
                  </Button>
                </>
              )}
              {mode === 'matrix' && (
                <>
                  <label>
                    筛选节点
                    <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} />
                  </label>
                  <div className="billing-scroll">
                    <table>
                      <thead>
                        <tr>
                          <th>节点</th>
                          <th>默认</th>
                          {data.plans.map((p) => (
                            <th key={p.id}>{p.name}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {data.items
                          .filter((n) => n.name.toLowerCase().includes(query.toLowerCase()))
                          .map((n) => (
                            <tr key={n.key}>
                              <th>{n.name}</th>
                              <td>{fmt(n.default.rate_x100)}</td>
                              {data.plans.map((p) => {
                                const v = data.matrix[p.id]?.[n.key]
                                return (
                                  <td key={p.id}>
                                    {v ? (
                                      <button
                                        className="ghost"
                                        onClick={() => {
                                          setPlanID(p.id)
                                          setTarget(n.key)
                                          setRate(String(v.rate_x100 / 100))
                                        }}
                                      >
                                        {fmt(v.rate_x100)} · {source(v.source)}
                                      </button>
                                    ) : (
                                      '未授权'
                                    )}
                                  </td>
                                )
                              })}
                            </tr>
                          ))}
                      </tbody>
                    </table>
                  </div>
                  <label>
                    编辑套餐
                    <Select
                      value={planID}
                      onChange={(e) => {
                        setPlanID(Number(e.target.value))
                        setTarget('all:0')
                      }}
                    >
                      <option value={0}>选择套餐</option>
                      {data.plans.map((p) => (
                        <option value={p.id} key={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </Select>
                  </label>
                </>
              )}
              {((isPlan && plan) || mode === 'user' || mode === 'batch') && (
                <section className="billing-block">
                  <h3>{plan?.name || titles[mode]}</h3>
                  {mode === 'batch' ? (
                    <>
                      <p>仅修改当前组成员的个人例外，成员变动不会自动跟随。</p>
                      <label>
                        处理方式
                        <Select value={action} onChange={(e) => setAction(e.target.value)}>
                          <option value="set">新增，已有同项时停止</option>
                          <option value="replace">新增或替换</option>
                          <option value="remove">清除此项</option>
                        </Select>
                      </label>
                    </>
                  ) : (
                    rules.map((r) => (
                      <div key={targetKey(r)} className="section-toolbar">
                        <span>
                          {names[targetKey(r)] || targetKey(r)} · {fmt(r.rate_x100)}{' '}
                          {r.expires_at ? '至 ' + new Date(r.expires_at * 1000).toLocaleString() : ''}
                        </span>
                        <Button size="sm" variant="outline" onClick={() => setRule(r)}>
                          恢复继承
                        </Button>
                      </div>
                    ))
                  )}
                  <label>
                    覆盖范围
                    <Select value={target} onChange={(e) => setTarget(e.target.value)}>
                      <option value="all:0">全部已授权节点</option>
                      <optgroup label="计费组">
                        {groups.map((g) => (
                          <option key={g.group_id} value={'group:' + g.group_id}>
                            {g.name}
                          </option>
                        ))}
                      </optgroup>
                      <optgroup label="指定节点">
                        {eligible.map((n) => (
                          <option key={n.key} value={n.key}>
                            {n.name}
                          </option>
                        ))}
                      </optgroup>
                    </Select>
                  </label>
                  {action !== 'remove' && priceField}
                  {!isPlan && action !== 'remove' && (
                    <label>
                      失效时间（本地时间，留空长期有效）
                      <input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} />
                    </label>
                  )}
                  <Button disabled={!price && action !== 'remove'} onClick={() => setRule()}>
                    预览变更
                  </Button>
                </section>
              )}
              {live && (
                <section className="billing-block">
                  <h3>实际生效倍率</h3>
                  {Object.entries(live.effective).map(([k, d]) => (
                    <div key={k}>
                      {names[k] || k} · {d.rate_x100 ? (live.applied?.[k] ? fmt(live.applied[k]) : d.rate_x100===100?'1×':'尚未确认') : '不可计量'} ·{' '}
                      {source(d.source)}
                      {d.rate_x100 && (live.applied?.[k] || 100) !== d.rate_x100
                        ? ' · 待切换至 ' + fmt(d.rate_x100)
                        : ''}
                    </div>
                  ))}
                  <h3>近期扣量明细</h3>
                  {usage.map((r, i) => (
                    <small key={i}>
                      {r.period_key} ·{' '}
                      {names[r.path_id ? 'proxy_path:' + r.path_id : 'inbound:' + r.inbound_id] || '历史节点'}{' '}
                      · {fmt(r.rate_x100)} · 传输 {formatBytes(r.actual_bytes)} · 扣除{' '}
                      {formatBytes(r.billed_bytes)}
                    </small>
                  ))}
                </section>
              )}
            </>
          )}
        </fieldset>
      )}
    </div>
  )
}
