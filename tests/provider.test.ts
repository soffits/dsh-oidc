import { EventEmitter } from 'node:events'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { PeerScope } from '@deepseek-ai/dsh-client-connection'
import { SWEEP_MILLISECONDS, SessionPeers } from '../src/provider.js'
import type { SessionEndReason, SessionSummary, SessionView } from '../src/state.js'

function fakePeer(): PeerScope {
  const lifetime = new AbortController()
  return {
    id: crypto.randomUUID(),
    signal: lifetime.signal,
    principal: { kind: 'owner' },
    interactions: 'answer',
    dispose: async () => {
      lifetime.abort()
    },
  } as unknown as PeerScope
}

function view(id: string): SessionView {
  return {
    id,
    kind: 'browser',
    principal: { issuer: 'https://id.example', subject: id, groups: [] },
    issuedAt: 0,
    lastUsedAt: 0,
    expiresAt: Number.MAX_SAFE_INTEGER,
    csrf: 'c',
  }
}

function setup() {
  const live = new Map<string, SessionView>([
    ['alice', view('alice')],
    ['bob', view('bob')],
  ])
  const listeners = new Set<(session: SessionSummary, reason: SessionEndReason) => void>()
  const created: PeerScope[] = []
  const sweep = vi.fn()
  const peers = new SessionPeers({
    session: (cookie) => {
      const value = /(?:^|;\s*)s=([^;]+)/u.exec(cookie ?? '')?.[1]
      return value === undefined ? undefined : live.get(value)
    },
    onSessionEnd: (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    sweep,
    createPeer: () => {
      const peer = fakePeer()
      created.push(peer)
      return peer
    },
  })
  const end = (id: string) => {
    live.delete(id)
    for (const listener of listeners) listener(view(id), 'logout')
  }
  return { peers, created, end, sweep, listeners }
}

const request = (cookie?: string) => ({ headers: cookie === undefined ? {} : { cookie } })

afterEach(() => {
  vi.useRealTimers()
})

describe('session Peers', () => {
  it('admits only requests with a live session, one Peer per session', () => {
    const { peers, created } = setup()
    peers.start()
    expect(peers.authenticate(request())).toBeUndefined()
    expect(peers.authenticate(request('s=mallory'))).toBeUndefined()
    const alice = peers.authenticate(request('a=1; s=alice'))
    expect(alice).toBeDefined()
    expect(peers.authenticate(request('s=alice'))).toBe(alice)
    expect(peers.authenticate({ headers: new Headers({ cookie: 's=alice' }) })).toBe(alice)
    const bob = peers.authenticate(request('s=bob'))
    expect(bob).not.toBe(alice)
    expect(created).toHaveLength(2)
    expect(peers.owns(alice)).toBe(true)
    expect(peers.owns(fakePeer())).toBe(false)
    expect(peers.owns(undefined)).toBe(false)
  })

  it('disposes the Peer when its session ends and admits nothing after', async () => {
    const { peers, end } = setup()
    peers.start()
    const alice = peers.authenticate(request('s=alice'))!
    end('alice')
    expect(alice.signal.aborted).toBe(true)
    expect(peers.authenticate(request('s=alice'))).toBeUndefined()
    expect(peers.size).toBe(0)
  })

  it('gives a live session a fresh Peer when its old one was disposed elsewhere', async () => {
    const { peers } = setup()
    const first = peers.authenticate(request('s=alice'))!
    await first.dispose()
    const second = peers.authenticate(request('s=alice'))
    expect(second).not.toBe(first)
    expect(second?.signal.aborted).toBe(false)
    expect(peers.size).toBe(1)
  })

  it('closes a socket admitted as its Peer when the Peer ends, and forgets closed sockets', async () => {
    const { peers, end } = setup()
    peers.start()
    const alice = peers.authenticate(request('s=alice'))!
    const open = Object.assign(new EventEmitter(), { destroy: vi.fn() })
    const closed = Object.assign(new EventEmitter(), { destroy: vi.fn() })
    peers.bind(alice, open)
    peers.bind(alice, closed)
    closed.emit('close')
    end('alice')
    expect(open.destroy).toHaveBeenCalledOnce()
    expect(closed.destroy).not.toHaveBeenCalled()
    const late = Object.assign(new EventEmitter(), { destroy: vi.fn() })
    peers.bind(alice, late)
    expect(late.destroy).toHaveBeenCalledOnce()
  })

  it('sweeps expired sessions every minute and stops cleanly', async () => {
    vi.useFakeTimers()
    const { peers, sweep, listeners } = setup()
    peers.start()
    const alice = peers.authenticate(request('s=alice'))!
    vi.advanceTimersByTime(SWEEP_MILLISECONDS)
    expect(sweep).toHaveBeenCalledOnce()
    await peers.stop()
    expect(alice.signal.aborted).toBe(true)
    expect(listeners.size).toBe(0)
    vi.advanceTimersByTime(SWEEP_MILLISECONDS)
    expect(sweep).toHaveBeenCalledOnce()
  })
})
