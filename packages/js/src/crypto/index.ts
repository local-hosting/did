export {
  PrivateKey,
  PublicKey,
  deriveEcdhAesGcmKeyFromSharedSecret,
  deriveSigningPrivateKeyFromSeed,
  encryptAnonymousForRecipient,
  ENCRYPTION_SCHEME_ECDH_AESGCM,
  generateKeysFromSeed,
  normalizeSeed
} from './keys.js'
export { compressedPublicKeyFromJwk } from './jwk-parity.js'
export { addMulticodecPrefix, removeMulticodecPrefix } from './multicodec.js'
export { generateSecureRandom, generateSecureRandomHex } from './random.js'
export {
  englishBip39Wordlist,
  englishMnemonicToEntropy,
  entropyToEnglishMnemonic,
  generateEnglishMnemonic,
  isEnglishBip39Word,
  mnemonicToSeed,
  validateEnglishMnemonic
} from './bip39.js'
export { pbkdf2Sha256 } from './pbkdf2.js'
export { sha256Bytes, sha256Hex } from './sha256.js'
export {
  coercePrivateKeyInput,
  decryptFromSender,
  decryptFromSenderToBytes,
  encryptForRecipient,
  publicKeyFromRecipientInput
} from './recipient-crypto.js'
export {
  configureEcdhWireDomains,
  DEFAULT_ECDH_AESGCM_HKDF_INFO,
  DEFAULT_ECDH_AESGCM_HKDF_SALT
} from './ecdh-wire-domains.js'
export {
  decryptSharedKeyBytes,
  decryptWithSharedKey,
  decryptWithSharedKeyToBytes,
  encryptSharedKeyBytes,
  encryptWithSharedKey,
  isSharedKeyCiphertext
} from './symmetric-aead.js'
export { hkdfSha256 } from './hkdf.js'
export { combineShares, splitSecret } from './shamir.js'
export type {
  JWK,
  JWKValidationResult,
  ShamirShare,
  SharedKeyCiphertext,
  SharedKeyCiphertextBytes
} from '../types/crypto.js'