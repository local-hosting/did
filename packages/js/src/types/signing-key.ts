/**
 * HKDF-SHA256 salt for BIP39 seed → secp256k1 signing key (v1).
 * Apps may override salt/info via {@link resolveSigningKeyHkdfInfo}.
 */
export const ENTITY_SIGNING_KEY_HKDF_SALT_V1 = 'identity.bip39-to-secp256k1-signing.hkdf-salt.v1' as const

export type SigningKeyHkdfOptions = {
  salt?: string
  info?: string
}

/** Default HKDF `info` UTF-8 string for a method/kind name (override per app for wire-stable derivations). */
export function defaultSigningKeyHkdfInfoV1(kind: string, prefix = 'identity.signing.v1'): string {
  const normalized = kind.trim().toLowerCase()
  if (!normalized) {
    throw new Error('signing kind required for HKDF info')
  }
  return `${prefix}.${normalized}`
}

export type SigningKeyHkdfRegistrySlice = {
  hkdfInfoV1?: Readonly<Record<string, string>>
  hkdfSaltV1?: string
}

export function resolveSigningKeyHkdfInfo(
  kind: string,
  registry?: SigningKeyHkdfRegistrySlice,
  options?: SigningKeyHkdfOptions
): { salt: string; info: string } {
  const registrySalt =
    typeof registry?.hkdfSaltV1 === 'string' && registry.hkdfSaltV1.length > 0
      ? registry.hkdfSaltV1
      : ENTITY_SIGNING_KEY_HKDF_SALT_V1
  if (options?.info) {
    return {
      salt: options.salt ?? registrySalt,
      info: options.info
    }
  }
  const info = registry?.hkdfInfoV1?.[kind] ?? defaultSigningKeyHkdfInfoV1(kind)
  return { salt: options?.salt ?? registrySalt, info }
}