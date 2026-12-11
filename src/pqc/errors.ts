export class PqcValidationError extends Error {
  constructor(readonly code: string) {
    super('Post-quantum trust data could not be validated.');
    this.name = 'PqcValidationError';
  }
}

export function requirePqc(value: unknown, code: string): asserts value {
  if (!value) throw new PqcValidationError(code);
}
