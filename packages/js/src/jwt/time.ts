import { createError } from '../error.js'

export function parseExpiresInStrict(expiresIn: string | number): number {
  if (typeof expiresIn === 'number') {
    if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
      throw createError('JWT_NOEXP', 'expiresIn must be a positive number of seconds')
    }
    return Math.floor(expiresIn)
  }
  const trimmed = expiresIn.trim()
  const match = trimmed.match(/^(\d+)([smhd])$/i)
  if (!match) {
    throw createError('JWT_NOEXP', `Invalid expiresIn: ${expiresIn}`)
  }
  const n = Number(match[1])
  const unit = match[2]?.toLowerCase()
  const mult = unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86400
  return n * mult
}