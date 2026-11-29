export function createError(code: string, message: string): Error & { code: string } {
  const error = new Error(message) as Error & { code: string }
  error.code = code
  return error
}

export function getErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message.trim() || error.name.trim() || 'Error'
  }
  if (typeof error === 'string') {
    return error
  }
  return String(error)
}