export function truncateDid(did: string, max = 24): string {
  if (did.length <= max) return did
  return `${did.slice(0, Math.floor(max / 2))}…${did.slice(-Math.ceil(max / 2))}`
}
