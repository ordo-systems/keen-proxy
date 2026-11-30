// Keeps the HTTP status and the server's machine-readable code, when present,
// available to callers alongside the server error.
export class ApiError extends Error {
  readonly status: number
  readonly code?: string

  constructor(status: number, message: string, code?: string) {
    super(message)
    this.status = status
    if (code) this.code = code
  }
}
