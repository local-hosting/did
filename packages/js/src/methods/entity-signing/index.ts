export * from './entity-signing-did.js'
export {
  ENTITY_SIGNING_DID_METHODS,
  type EntitySigningDidMethod,
  type ParsedEntitySigningDid,
  type DIDEntityString,
  type DIDEntityStringFor
} from './entity-signing-types.js'
export {
  configureEntitySigningRegistry,
  createEntitySigningRegistry,
  getEntitySigningRegistry,
  DEFAULT_ENTITY_SIGNING_REGISTRY,
  type EntitySigningRegistry
} from './registry.js'
export {
  createEntitySigningMethod,
  entitySigningMethod,
  entitySigningResolverMethodNames,
  formatEntityDidFromPublicKey,
  toDidKey
} from './entity-method.js'