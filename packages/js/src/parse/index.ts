export { parseDidUri, type ParsedDidUri } from './parse-did-uri.js'
export { ENTITY_SIGNING_DID_METHODS } from '../methods/entity-signing/entity-signing-types.js'
export {
  entityKindFromDid,
  entityKindFromDidLoose,
  extractMultibaseKeyString,
  formatEntityDidUri,
  isValidSigningMultibaseKey,
  parseEntitySigningDid,
  requireSigningDid,
  signingDidsShareMultibaseKey
} from '../methods/entity-signing/entity-signing-did.js'