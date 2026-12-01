/** Minimum base58btc payload length after multibase `z`. */
export const MIN_SIGNING_MULTIBASE_BODY_LEN = 24

/**
 * Maximum base58btc payload length after multibase `z`.
 * Compressed multicodec secp256k1 is ~48 chars; uncompressed ~90. Cap rejects CPU DoS.
 */
export const MAX_SIGNING_MULTIBASE_BODY_LEN = 140
