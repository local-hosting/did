import { threadId } from 'node:worker_threads'

/**
 * Vitest (and Node worker_threads) namespace for per-worker isolation.
 * Returns `main` on the main thread, `worker-<id>` in pool workers.
 */
export function vitestWorkerNamespace(): string {
  return threadId === 0 ? 'main' : `worker-${threadId}`
}