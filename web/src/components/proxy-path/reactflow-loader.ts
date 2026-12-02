import type * as ReactFlowModule from 'reactflow'

let cachedModule: typeof ReactFlowModule | null = null
let pendingLoad: Promise<typeof ReactFlowModule> | null = null

export function getLoadedReactFlow(): typeof ReactFlowModule | null {
  return cachedModule
}

export function loadReactFlow(): Promise<typeof ReactFlowModule> {
  if (cachedModule) return Promise.resolve(cachedModule)
  if (!pendingLoad) {
    pendingLoad = Promise.all([
      import('reactflow'),
      import('reactflow/dist/style.css'),
      import('./ProxyCanvas.css'),
    ]).then(([mod]) => {
      cachedModule = mod
      return mod
    })
  }
  return pendingLoad
}
