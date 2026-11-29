import { GENERIC_ENTITY_METHODS } from '../../types/alias.js'

/** Generic library default methods — apps extend via registry. */
export const ENTITY_SIGNING_DID_METHODS = [...GENERIC_ENTITY_METHODS] as const

export type EntitySigningDidMethod = string


export type DIDEntityStringFor<K extends string = string> = `did:${K}:${string}`

export type DIDEntityString = `did:${string}:${string}`

export type ParsedEntitySigningDid = {
  readonly method: string
  readonly entityKind: string
  readonly multibaseKey: string
}