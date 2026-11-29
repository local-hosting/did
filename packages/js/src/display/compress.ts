import { createError } from '../error.js'

/**
 * XOR-segment compress (angry-purple-tiger / Helium style).
 * @param bytes - byte values 0..255
 * @param target - number of output indices (3 for triplet names)
 */
export function compressBytes(bytes: number[], target: number): number[] {
  const { length } = bytes
  if (target > length) {
    throw createError('ALIAS_COMPRESS', 'Fewer input bytes than requested output')
  }
  const segSize = (length / target) >> 0
  const segments: number[][] = []
  for (let i = 0; i < segSize * target; i += segSize) {
    segments.push(bytes.slice(i, i + segSize))
  }
  const lastIndex = segments.length - 1
  const lastSeg = segments[lastIndex]
  if (lastSeg === undefined) {
    throw createError('ALIAS_COMPRESS', 'Internal: empty segment list')
  }
  segments[lastIndex] = lastSeg.concat(bytes.slice(target * segSize))
  return segments.map(x => x.reduce((acc, curr) => acc ^ curr))
}
