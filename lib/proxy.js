/**
 * Optional SSH transport proxy.
 *
 * SSH_PROXY=http://[user:pass@]host:port
 * NO_PROXY / no_proxy bypasses it for matching destinations.
 */
import { createConnection } from 'node:net'

const DEFAULT_PROXY_PORT = 80
const DEFAULT_CONNECT_TIMEOUT_MS = 15_000
const MAX_CONNECT_RESPONSE_BYTES = 16 * 1024

function envValue(env, name) {
  const value = env ? env[name] : undefined
  return typeof value === 'string' ? value.trim() : ''
}

function stripBrackets(host) {
  const value = String(host || '').trim().toLowerCase().replace(/\.$/, '')
  return value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value
}

function splitNoProxyEntry(raw) {
  const value = String(raw || '').trim()
  if (!value) return null
  if (value.startsWith('[')) {
    const match = /^\[([^\]]+)\](?::(\d+))?$/.exec(value)
    if (match) return { host: stripBrackets(match[1]), port: match[2] ? Number(match[2]) : null }
  }
  const colons = (value.match(/:/g) || []).length
  if (colons === 1) {
    const index = value.lastIndexOf(':')
    const port = value.slice(index + 1)
    if (/^\d+$/.test(port)) return { host: stripBrackets(value.slice(0, index)), port: Number(port) }
  }
  return { host: stripBrackets(value), port: null }
}

/** Parse SSH_PROXY. Empty means direct; only HTTP CONNECT proxies are supported. */
export function parseProxyEnv(env = process.env) {
  const raw = envValue(env, 'SSH_PROXY') || envValue(env, 'ssh_proxy')
  if (!raw) return null
  const withScheme = raw.includes('://') ? raw : `http://${raw}`
  let url
  try {
    url = new URL(withScheme)
  } catch {
    throw new Error('SSH_PROXY is not a valid proxy URL')
  }
  if (url.protocol !== 'http:') {
    throw new Error(`SSH_PROXY only supports http:// proxies; got ${url.protocol}`)
  }
  const host = stripBrackets(url.hostname)
  if (!host) throw new Error('SSH_PROXY is missing a proxy host')
  const port = url.port ? Number(url.port) : DEFAULT_PROXY_PORT
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('SSH_PROXY has an invalid proxy port')
  }
  let username = ''
  let password = ''
  try {
    username = url.username ? decodeURIComponent(url.username) : ''
    password = url.password ? decodeURIComponent(url.password) : ''
  } catch {
    throw new Error('SSH_PROXY has invalid percent-encoding in its credentials')
  }
  return { host, port, username, password }
}

/** True when the configured NO_PROXY list covers the destination. */
export function shouldBypassProxy(targetHost, targetPort, env = process.env) {
  const raw = envValue(env, 'NO_PROXY') || envValue(env, 'no_proxy')
  if (!raw) return false
  const target = stripBrackets(targetHost)
  const port = Number(targetPort) || 22
  for (const item of raw.split(',')) {
    const entry = splitNoProxyEntry(item)
    if (!entry || !entry.host) continue
    if (entry.host === '*') return true
    if (entry.port !== null && entry.port !== port) continue
    const suffix = entry.host.startsWith('.') ? entry.host.slice(1) : entry.host
    if (!suffix) continue
    if (target === suffix || target.endsWith(`.${suffix}`)) return true
  }
  return false
}

function formatAuthority(host, port) {
  const value = String(host || '').trim()
  const authorityHost = value.includes(':') && !value.startsWith('[') ? `[${value}]` : value
  return `${authorityHost}:${port}`
}

function proxyError(message) {
  return new Error(`SSH proxy CONNECT failed: ${message}`)
}

/**
 * Dial the target through an HTTP CONNECT proxy and resolve with the raw
 * socket. Any bytes the proxy read ahead of the SSH banner are put back.
 */
export function openProxySocket(proxy, targetHost, targetPort, options = {}) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ host: proxy.host, port: proxy.port })
    const authority = formatAuthority(targetHost, targetPort)
    const signal = options.signal
    const timeoutMs = Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_CONNECT_TIMEOUT_MS
    let settled = false
    let buffer = Buffer.alloc(0)
    let timer

    const cleanup = () => {
      clearTimeout(timer)
      socket.removeListener('connect', onConnect)
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
      signal?.removeEventListener('abort', onAbort)
    }
    const fail = (error) => {
      if (settled) return
      settled = true
      cleanup()
      try { socket.destroy() } catch {}
      reject(error)
    }
    const onAbort = () => fail(proxyError('aborted'))
    const onError = (error) => fail(proxyError(error && error.message ? error.message : String(error)))
    const onClose = () => fail(proxyError('connection closed before the tunnel was established'))
    const finish = (rest) => {
      if (settled) return
      settled = true
      cleanup()
      try { socket.setNoDelay(true) } catch {}
      socket.pause()
      if (rest.length) socket.unshift(rest)
      resolve(socket)
    }
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk])
      if (buffer.length > MAX_CONNECT_RESPONSE_BYTES) {
        fail(proxyError('response headers are too large'))
        return
      }
      const end = buffer.indexOf('\r\n\r\n')
      if (end === -1) return
      const head = buffer.subarray(0, end).toString('latin1')
      const rest = buffer.subarray(end + 4)
      const statusLine = head.split('\r\n', 1)[0] || ''
      const match = /^HTTP\/\d(?:\.\d)?\s+(\d{3})\b/i.exec(statusLine)
      const status = match ? Number(match[1]) : 0
      if (status < 200 || status >= 300) {
        fail(proxyError(statusLine || 'invalid CONNECT response'))
        return
      }
      finish(rest)
    }
    const onConnect = () => {
      const lines = [
        `CONNECT ${authority} HTTP/1.1`,
        `Host: ${authority}`,
      ]
      if (proxy.username) {
        const token = Buffer.from(`${proxy.username}:${proxy.password}`, 'utf8').toString('base64')
        lines.push(`Proxy-Authorization: Basic ${token}`)
      }
      lines.push('', '')
      socket.write(lines.join('\r\n'))
    }

    if (signal?.aborted) {
      fail(proxyError('aborted'))
      return
    }
    if (signal) signal.addEventListener('abort', onAbort, { once: true })
    timer = setTimeout(() => fail(proxyError('timed out')), timeoutMs)
    timer.unref?.()
    socket.once('connect', onConnect)
    socket.on('data', onData)
    socket.on('error', onError)
    socket.once('close', onClose)
  })
}

/**
 * Resolve the proxy for this destination. Returns null for a direct connection
 * (no SSH_PROXY or excluded by NO_PROXY).
 */
export function openSshProxySocket(targetHost, targetPort, options = {}) {
  const env = options.env || process.env
  const proxy = parseProxyEnv(env)
  if (!proxy) return Promise.resolve(null)
  if (shouldBypassProxy(targetHost, targetPort, env)) return Promise.resolve(null)
  return openProxySocket(proxy, targetHost, targetPort, options)
}
