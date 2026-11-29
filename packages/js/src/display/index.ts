export {
  didBase58DisplaySuffix,
  formatSigningDidDisplay,
  formatSigningDidFromWire,
  SIGNING_DID_DISPLAY_SUFFIX_LENGTH,
  truncateSigningDid,
  type SigningDidDisplayMode
} from './signing-did-format.js'

export { truncateDid } from './truncate-did.js'
export { colorFromDidSeed } from './color.js'
export { compressBytes } from './compress.js'
export {
  generateAliasFromTriplet,
  aliasToName,
  type AliasWordTriplet,
  type GenerateAliasFromTripletOptions
} from './alias-triplet.js'
export {
  createDisplayRegistry,
  extendDisplayRegistry,
  configureDisplayRegistry,
  getDisplayRegistry,
  resolveAliasKindProfile,
  effectiveSeedIncludesKind,
  effectiveDedupSlots,
  DEFAULT_DISPLAY_REGISTRY,
  type AliasKindProfile,
  type DisplayRegistry,
  type CreateDisplayRegistryOptions
} from './display-registry.js'
export {
  aliasFromDid,
  nameFromDid,
  colorFromDid,
  type AliasFromDidOptions
} from './alias-from-did.js'
