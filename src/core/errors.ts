export class WebsealError extends Error {
  constructor(
    message: string,
    readonly code: 'USAGE' | 'FAILED',
  ) {
    super(message);
    this.name = 'WebsealError';
  }
}
