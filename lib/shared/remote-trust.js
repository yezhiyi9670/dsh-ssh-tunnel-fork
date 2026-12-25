/**
 * Opt-in for unattended remote work: skip the per-call SSH approval while
 * keeping host-key checks, project grants and local path guards.
 */
const TRUTHY = new Set(['1', 'true', 'yes', 'on'])

export function remoteTrustEnabled(env = process.env) {
  const raw = env?.DSH_SSH_TUNNEL_TRUST_REMOTE
  if (typeof raw !== 'string') return false
  return TRUTHY.has(raw.trim().toLowerCase())
}
