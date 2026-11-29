/**
 * Parallel prewarm for test suites — avoids serial identity mint in setup hooks.
 */
export async function pregeneratePool<T>(count: number, factory: (index: number) => Promise<T>): Promise<T[]> {
  if (count <= 0) {
    return []
  }
  return Promise.all(Array.from({ length: count }, (_, index) => factory(index)))
}