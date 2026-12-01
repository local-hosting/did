/** Default ECDH+AES-GCM HKDF domain strings (vendor-neutral wire). */
export const DEFAULT_ECDH_AESGCM_HKDF_SALT = 'identity-ecdh-aesgcm-v1'
export const DEFAULT_ECDH_AESGCM_HKDF_INFO = 'encryption-key'

let ecdhSaltUtf8 = DEFAULT_ECDH_AESGCM_HKDF_SALT
let ecdhInfoUtf8 = DEFAULT_ECDH_AESGCM_HKDF_INFO

export function configureEcdhWireDomains(saltUtf8: string, infoUtf8: string = DEFAULT_ECDH_AESGCM_HKDF_INFO): void {
  if (!saltUtf8 || !infoUtf8) {
    throw new Error('ECDH wire domains require non-empty salt and info')
  }
  ecdhSaltUtf8 = saltUtf8
  ecdhInfoUtf8 = infoUtf8
}

export function ecdhAesGcmHkdfSalt(): Uint8Array {
  return new TextEncoder().encode(ecdhSaltUtf8)
}

export function ecdhAesGcmHkdfInfo(): Uint8Array {
  return new TextEncoder().encode(ecdhInfoUtf8)
}