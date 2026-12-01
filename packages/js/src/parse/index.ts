export { parseDidUri, type ParsedDidUri } from './parse-did-uri.js'
export { ENTITY_SIGNING_DID_METHODS } from '../methods/entity-signing/entity-signing-types.js'
export {
  entityKindFromDid,
  entityKindFromDidLoose,
  extractMultibaseKeyString,
  formatEntityDidUri,
  isValidSigningMultibaseKey,
  MAX_SIGNING_MULTIBASE_BODY_LEN,
  MIN_SIGNING_MULTIBASE_BODY_LEN,
  parseEntitySigningDid,
  requireSigningDid,
  signingDidsShareMultibaseKey
} from '../methods/entity-signing/entity-signing-did.js'