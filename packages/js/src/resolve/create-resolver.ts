import type { DidMethod, DidResolutionResult } from '../types/method.js'
import { keyMethod } from '../methods/key/key-method.js'
import { jwkMethod } from '../methods/jwk/jwk-method.js'
import { entitySigningMethod } from '../methods/entity-signing/entity-method.js'

export type Resolver = {
  resolve(did: string): Promise<DidResolutionResult>
}

function methodNames(method: DidMethod): string[] {
  const name = method.methodName
  return typeof name === 'string' ? [name] : [...name]
}

export function createResolver(methods: DidMethod[] = [keyMethod, jwkMethod, entitySigningMethod]): Resolver {
  const byName = new Map<string, DidMethod>()
  for (const method of methods) {
    for (const n of methodNames(method)) {
      byName.set(n, method)
    }
  }

  return {
    async resolve(did: string): Promise<DidResolutionResult> {
      const match = did.match(/^did:([^:]+):/i)
      if (!match) {
        return {
          didDocument: null,
          didResolutionMetadata: { error: 'invalidDid', errorMessage: 'Missing did:method:' },
          didDocumentMetadata: {}
        }
      }
      const driver = byName.get(match[1]?.toLowerCase() ?? '')
      if (!driver) {
        return {
          didDocument: null,
          didResolutionMetadata: { error: 'methodNotSupported' },
          didDocumentMetadata: {}
        }
      }
      const result = driver.resolve(did)
      return result instanceof Promise ? result : Promise.resolve(result)
    }
  }
}