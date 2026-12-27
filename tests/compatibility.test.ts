import { describe, expect, it } from 'vitest'
import type { Context } from '@deepseek-ai/cordis'
import type {
  ConnectionAuthentication,
  HostConnectionHandle,
} from '@deepseek-ai/dsh-client-connection'
import type { CredentialProvider } from '@deepseek-ai/dsh-credentials'
import type {} from '@deepseek-ai/dsh-host-webserver'
import type { PeerScope } from '@deepseek-ai/dsh-client-connection'
import { apply, inject, name } from '../src/index.js'
import type { SessionPeers } from '../src/provider.js'
import {
  REQUIRED_SEAMS,
  RuntimeCompatibilityError,
  assertRuntimeCompatibility,
} from '../src/compatibility.js'

// Compile-time seam checks against the installed DSH type declarations. If an
// upstream release changes one of these signatures, typecheck fails here.
type Assert<T extends true> = T
export type SeamTypes = [
  Assert<
    ConnectionAuthentication['register'] extends (provider: SessionPeers) => () => Promise<void>
      ? true
      : false
  >,
  Assert<
    HostConnectionHandle['createPeer'] extends (options: {
      principal: { kind: 'owner' }
    }) => PeerScope
      ? true
      : false
  >,
  Assert<
    CredentialProvider['resolve'] extends (...args: never[]) => Promise<unknown> ? true : false
  >,
  Assert<Context['effect'] extends (...args: never[]) => unknown ? true : false>,
  Assert<
    HostConnectionHandle['fetch']['register'] extends (route: never) => () => Promise<void>
      ? true
      : false
  >,
]

const CONNECTION = {
  createPeer: () => ({}),
  authentication: { register: () => async () => undefined },
  fetch: { register: () => async () => undefined },
}

function host(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    effect: () => undefined,
    webServer: {},
    connection: CONNECTION,
    credentials: { resolve: async () => undefined },
    on: () => undefined,
    provide: () => () => undefined,
    ...overrides,
  }
}

const config = {
  issuer: 'https://id.example/tenant',
  clientId: 'client',
  publicOrigin: 'https://dsh.example',
  allowedSubjects: [{ issuer: 'https://id.example/tenant', subject: 'operator' }],
}

describe('DSH host seam check', () => {
  it('exposes the Cordis plugin shape', () => {
    expect(name).toBe('soffits-oidc')
    expect(inject).toEqual(['webServer', 'connection', 'connection.authentication', 'credentials'])
    expect(typeof apply).toBe('function')
    // The web server is injected for its request event, which has no member to
    // check, and the authentication sub-service is checked as part of connection.
    expect([...new Set(REQUIRED_SEAMS.map(({ service }) => service))].sort()).toEqual([
      'connection',
      'credentials',
    ])
  })

  it('declares DSH peer ranges instead of exact versions', async () => {
    const manifest = (await import('../package.json', { with: { type: 'json' } })).default
    for (const peer of [
      '@deepseek-ai/dsh-client-connection',
      '@deepseek-ai/dsh-credentials',
      '@deepseek-ai/dsh-host-webserver',
    ] as const) {
      expect(manifest.peerDependencies[peer]).toBe(manifest.engines.dsh)
    }
    expect(manifest.engines.dsh).toMatch(/^>=0\.3\.0-alpha\.1 <0\.5\.0-0$/u)
  })

  it('accepts a host that provides every seam', () => {
    expect(() => assertRuntimeCompatibility(host())).not.toThrow()
  })

  it.each([
    [
      'connection',
      { connection: { ...CONNECTION, createPeer: 'not-a-function' } },
      'ctx.connection.createPeer()',
    ],
    [
      'connection fetch',
      { connection: { ...CONNECTION, fetch: undefined } },
      'ctx.connection.fetch.register()',
    ],
    [
      'authentication',
      { connection: { ...CONNECTION, authentication: undefined } },
      'ctx.connection.authentication.register()',
    ],
    ['credentials', { credentials: undefined }, 'ctx.credentials.resolve()'],
    ['effect', { effect: undefined }, 'ctx.effect()'],
  ])('names a missing %s seam', (_label, overrides, expected) => {
    let thrown: unknown
    try {
      assertRuntimeCompatibility(host(overrides))
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBeInstanceOf(RuntimeCompatibilityError)
    const error = thrown as RuntimeCompatibilityError
    expect(error.code).toBe('DSH_OIDC_UNSUPPORTED_RUNTIME')
    expect(error.missing).toHaveLength(1)
    expect(error.message).toContain(expected)
  })

  it('treats a throwing getter as a missing seam', () => {
    const ctx = host()
    Object.defineProperty(ctx, 'connection', {
      get() {
        throw new Error('service not ready')
      },
    })
    expect(() => assertRuntimeCompatibility(ctx)).toThrow(/createPeer/u)
    expect(() => assertRuntimeCompatibility(null)).toThrow(RuntimeCompatibilityError)
  })

  it('registers no route when a seam is missing', async () => {
    const listened: string[] = []
    const ctx = host({
      connection: {},
      on: (event: string) => listened.push(event),
    }) as unknown as Context
    await expect(apply(ctx, config)).rejects.toBeInstanceOf(RuntimeCompatibilityError)
    expect(listened).toEqual([])
  })

  it('answers exactly its sign-in paths ahead of DSH routing and passes everything else on', async () => {
    type Listener = (req: unknown, res: unknown, next: () => Promise<void>) => Promise<void>
    const listeners = new Map<string, Listener>()
    const effects: unknown[] = []
    const ctx = host({
      logger: {},
      on: (event: string, listener: Listener) => listeners.set(event, listener),
      effect(factory: () => unknown) {
        effects.push(factory())
      },
    }) as unknown as Context

    await apply(ctx, config)

    const route = listeners.get('webserver/request')!
    const answered = async (url: string) => {
      let passed = false
      const res = { writeHead: () => res, end: () => undefined }
      await route({ url, method: 'OPTIONS', headers: { host: 'dsh.example' } }, res, async () => {
        passed = true
      })
      return !passed
    }
    for (const path of [
      '/auth/login',
      '/auth/callback?code=x',
      '/auth/check',
      '/auth/signin',
      '/_dsh-oidc/session',
      '/auth/logout',
    ])
      expect(await answered(path), path).toBe(true)
    for (const path of ['/', '/auth/other', '/auth/login/', '/x/../auth/login', '/api/x'])
      expect(await answered(path), path).toBe(false)
    // The session Peers, the authentication provider and the three /api/dsh-oidc Fetch routes.
    expect(effects).toHaveLength(5)
  })

  it('always provides requestIdentity, guards /api by default, and listens for prompts only when senderContext is on', async () => {
    const listened: string[] = []
    const provided: string[] = []
    const make = () =>
      host({
        logger: {},
        effect: (factory: () => unknown) => factory(),
        on: (name: string) => listened.push(name),
        provide: (name: string) => {
          provided.push(name)
          return () => undefined
        },
      }) as unknown as Context
    await apply(make(), { ...config, requireSessionOnApi: false })
    expect(provided).toEqual(['requestIdentity'])
    expect(listened).toEqual(['webserver/request', 'webserver/upgrade', 'connection/request'])
    listened.length = 0
    // The /api guard adds one more connection/request listener, on by default.
    await apply(make(), config)
    expect(listened).toEqual([
      'webserver/request',
      'webserver/upgrade',
      'connection/request',
      'connection/request',
    ])
    listened.length = 0
    await apply(make(), { ...config, senderContext: true })
    expect(listened).toEqual([
      'webserver/request',
      'webserver/upgrade',
      'connection/request',
      'connection/request',
      'connection/request',
      'agent/inbox/inserted',
      'agent/inbox/discarded',
      'agent/pre-step',
    ])
  })

  it('takes a bare bundle row from the environment and registers nothing when it is incomplete', async () => {
    const saved = { ...process.env }
    const routes: string[] = []
    const info: string[] = []
    const ctx = host({
      logger: { info: (message: string) => info.push(message) },
      on: (event: string) => routes.push(event),
      effect: (factory: () => unknown) => factory(),
    }) as unknown as Context
    try {
      for (const key of Object.keys(process.env))
        if (key.startsWith('DSH_OIDC_')) Reflect.deleteProperty(process.env, key)
      await expect(apply(ctx, undefined)).rejects.toThrow(/issuer is required/u)
      expect(routes).toEqual([])
      Object.assign(process.env, {
        DSH_OIDC_ISSUER: 'https://id.example',
        DSH_OIDC_CLIENT_ID: 'client',
        DSH_OIDC_PUBLIC_ORIGIN: 'https://dsh.example/',
        DSH_OIDC_ALLOWED_SUBJECTS: '["operator"]',
      })
      await apply(ctx, undefined)
      expect(routes).toContain('webserver/request')
      expect(info.join('\n')).toContain('issuer, clientId, publicOrigin, allowedSubjects')
      expect(info.join('\n')).not.toContain('operator')
    } finally {
      for (const key of Object.keys(process.env))
        if (key.startsWith('DSH_OIDC_')) Reflect.deleteProperty(process.env, key)
      Object.assign(process.env, saved)
    }
  })
})

describe('gateway mode wiring', () => {
  const gateway = { ...config, mode: 'gateway' as const, gatewayListen: '127.0.0.1:39999' }

  it('refuses to start while DSH itself listens beyond loopback', async () => {
    const listened: string[] = []
    const ctx = host({
      logger: { info: () => undefined, warn: () => undefined },
      webServer: { host: '0.0.0.0', getOrigin: () => 'http://0.0.0.0:3080' },
      on: (event: string) => listened.push(event),
    }) as unknown as Context
    await expect(apply(ctx, gateway)).rejects.toThrow(/loopback/u)
    expect(listened).toEqual([])
  })

  it('names a DSH without getOrigin as unsupported', async () => {
    const ctx = host({
      webServer: { host: '127.0.0.1' },
    }) as unknown as Context
    await expect(apply(ctx, gateway)).rejects.toBeInstanceOf(RuntimeCompatibilityError)
  })
})
