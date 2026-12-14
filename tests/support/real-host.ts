import { Context } from '@deepseek-ai/cordis'
import * as connectionPlugin from '@deepseek-ai/dsh-client-connection'
import * as tokenPlugin from '@deepseek-ai/dsh-host-authentication-token'
import { WebServer, type WebEntryUrl } from '@deepseek-ai/dsh-host-webserver'
import type { Principal } from '../../src/policy.js'
import { SessionPeers } from '../../src/provider.js'
import { SESSION_COOKIE, readCookie, type SessionView } from '../../src/state.js'

/**
 * A real DSH Connection, web server and default token login on loopback,
 * with this plugin's provider admitting the given cookie values as sessions.
 * `tokenCookie` is the Cookie header of a browser signed in only through
 * DSH's own launch token.
 */
export async function realHost(sessions: Readonly<Record<string, Principal>>) {
  const root = new Context()
  const records = new Map<string, unknown>()
  root.provide('credentials')
  root.set('credentials', {
    async modifyRecord(key: string, mutate: (current: unknown) => Promise<unknown>) {
      const next = await mutate(records.get(key))
      if (next !== undefined) records.set(key, next)
      return records.get(key)
    },
  })
  await root.plugin(WebServer, { host: '127.0.0.1', port: 0 })
  await root.plugin(connectionPlugin, {})
  await root.plugin(tokenPlugin, {})
  const peers = new SessionPeers({
    session(cookie) {
      const value = readCookie(cookie, SESSION_COOKIE)
      const principal = value === undefined ? undefined : sessions[value]
      if (value === undefined || principal === undefined) return undefined
      const view: SessionView = {
        id: value,
        kind: 'browser',
        principal,
        issuedAt: 0,
        lastUsedAt: 0,
        expiresAt: Number.MAX_SAFE_INTEGER,
        csrf: 'c',
      }
      return view
    },
    onSessionEnd: () => () => undefined,
    sweep: () => undefined,
    createPeer: () => root.connection.createPeer({ principal: { kind: 'owner' } }),
  })
  root['connection.authentication'].register(peers)
  const origin = root.webServer.getOrigin()
  const entries: WebEntryUrl[] = []
  root.emit(root.webServer, 'webserver/entry-url', `${origin}/`, entries)
  const launch = entries[0]?.url
  if (launch === undefined) throw new Error('the token plugin published no launch URL')
  const exchange = await fetch(launch, { redirect: 'manual' })
  const tokenCookie = (exchange.headers.get('set-cookie') ?? '').split(';', 1)[0] ?? ''
  if (!tokenCookie.startsWith('dsh-auth-')) throw new Error('no token cookie')
  return { root, origin, tokenCookie, peers }
}
