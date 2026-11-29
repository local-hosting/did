import type { DidMethod, DidResolutionResult } from '../types/method.js'
import { keyMethod } from '../methods/key/key-method.js'
import { jwkMethod } from '../methods/jwk/jwk-method.js'
import {
  entitySigningMethod,
  entitySigningResolverMethodNames
} from '../methods/entity-signing/entity-method.js'
import { getEntitySigningRegistry } from '../methods/entity-signing/registry.js'

export type Resolver = {
  resolve(did: string): Promise<DidResolutionResult>
}

function methodNames(method: DidMethod): string[] {
  const name = method.methodName
  return typeof name === 'string' ? [name] : [...name]
}

function notFound(error: string, errorMessage?: string): DidResolutionResult {
  return {
    didDocument: null,
    didResolutionMetadata: errorMessage ? { error, errorMessage } : { error },
    didDocumentMetadata: {}
  }
}

/**
 * Build a DID resolver.
 *
 * Default stack: `did:key`, `did:jwk`, plus {@link entitySigningMethod} which follows
 * {@link getEntitySigningRegistry} at resolve time (including method aliases).
 * Pass an explicit `methods` array to freeze drivers (e.g. `createEntitySigningMethod(appRegistry)`).
 */
export function createResolver(methods: DidMethod[] = [keyMethod, jwkMethod, entitySigningMethod]): Resolver {
  const byName = new Map<string, DidMethod>()
  let liveEntity: DidMethod | null = null

  for (const method of methods) {
    if (method === entitySigningMethod) {
      liveEntity = method
      continue
    }
    for (const n of methodNames(method)) {
      byName.set(n.toLowerCase(), method)
    }
  }

  return {
    async resolve(did: string): Promise<DidResolutionResult> {
      const match = did.match(/^did:([^:]+):/i)
      if (!match) {
        return notFound('invalidDid', 'Missing did:method:')
      }
      const methodSegment = match[1]?.toLowerCase() ?? ''
      let driver = byName.get(methodSegment)
      if (!driver && liveEntity) {
        const liveNames = new Set(
          entitySigningResolverMethodNames(getEntitySigningRegistry()).map(n => n.toLowerCase())
        )
        if (liveNames.has(methodSegment)) {
          driver = liveEntity
        }
      }
      if (!driver) {
        return notFound('methodNotSupported')
      }
      const result = driver.resolve(did)
      return result instanceof Promise ? result : Promise.resolve(result)
    }
  }
}
