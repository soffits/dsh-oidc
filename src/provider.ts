import type {
  AuthenticationProvider,
  ConnectionTrustRequest,
  PeerScope,
} from '@deepseek-ai/dsh-client-connection'
import type { SessionEndReason, SessionSummary, SessionView } from './state.js'

/**
 * DSH sign-in through this plugin's own session.
 *
 * DSH asks each registered authentication provider in turn who a request
 * speaks for. This one reads the plugin's HttpOnly session cookie and answers
 * with an owner Peer of its own, one per live OIDC session, created on first
 * use. When the session ends (sign-out, revocation, expiry) its Peer is
 * disposed, which ends its streams and closes the WebSockets it opened, so
 * the browser is signed out of DSH at once.
 *
 * Expired sessions are swept once a minute, so an idle browser's Peer and
 * sockets go away even when no further request arrives.
 */

/** How often expired sessions are swept, which disposes their Peers. */
export const SWEEP_MILLISECONDS = 60_000

/** What the provider needs from the rest of the plugin. */
export interface SessionPeerHost {
  /** The live session a raw Cookie header names, refreshing its last use. */
  session(cookie: string | undefined): SessionView | undefined
  onSessionEnd(listener: (session: SessionSummary, reason: SessionEndReason) => void): () => void
  sweep(): void
  /** A fresh owner Peer owned by the plugin. */
  createPeer(): PeerScope
}

interface Socketlike {
  destroy(): void
  once(event: 'close', listener: () => void): unknown
}

function cookieHeader(headers: ConnectionTrustRequest['headers']): string | undefined {
  if (headers instanceof Headers) return headers.get('cookie') ?? undefined
  const value = headers.cookie
  if (typeof value === 'string') return value
  return Array.isArray(value) ? value.join('; ') : undefined
}

export class SessionPeers implements AuthenticationProvider {
  private readonly peers = new Map<string, PeerScope>()
  private readonly owned = new WeakSet<PeerScope>()
  private disposeEnd: (() => void) | undefined
  private sweepTimer: NodeJS.Timeout | undefined

  constructor(private readonly host: SessionPeerHost) {}

  /** Follow session ends and start the expiry sweep. */
  start(): void {
    this.disposeEnd = this.host.onSessionEnd((session) => {
      this.end(session.id)
    })
    this.sweepTimer = setInterval(() => {
      this.host.sweep()
    }, SWEEP_MILLISECONDS)
    this.sweepTimer.unref()
  }

  /** Stop following sessions and dispose every Peer. */
  async stop(): Promise<void> {
    clearInterval(this.sweepTimer)
    this.disposeEnd?.()
    const peers = [...this.peers.values()]
    this.peers.clear()
    await Promise.all(peers.map((peer) => peer.dispose()))
  }

  authenticate(request: ConnectionTrustRequest): PeerScope | undefined {
    const session = this.host.session(cookieHeader(request.headers))
    if (session === undefined) return undefined
    const existing = this.peers.get(session.id)
    if (existing !== undefined && !existing.signal.aborted) return existing
    const peer = this.host.createPeer()
    this.peers.set(session.id, peer)
    this.owned.add(peer)
    peer.signal.addEventListener(
      'abort',
      () => {
        if (this.peers.get(session.id) === peer) this.peers.delete(session.id)
      },
      { once: true },
    )
    return peer
  }

  /** Whether `peer` is one this provider handed out. */
  owns(peer: PeerScope | undefined): peer is PeerScope {
    return peer !== undefined && this.owned.has(peer)
  }

  /** Close `socket` when the Peer it was admitted as ends. */
  bind(peer: PeerScope, socket: Socketlike): void {
    if (peer.signal.aborted) {
      socket.destroy()
      return
    }
    const close = () => {
      socket.destroy()
    }
    peer.signal.addEventListener('abort', close, { once: true })
    socket.once('close', () => {
      peer.signal.removeEventListener('abort', close)
    })
  }

  /** Live Peers; for tests and diagnostics. */
  get size(): number {
    return this.peers.size
  }

  private end(sessionId: string): void {
    const peer = this.peers.get(sessionId)
    if (peer === undefined) return
    this.peers.delete(sessionId)
    void peer.dispose()
  }
}
