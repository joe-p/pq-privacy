/** The base class for every error this SDK throws */
export class AlgorandUltraHonkError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = new.target.name
  }
}

/** The inputs do not match the circuit's argument types */
export class InvalidInputError extends AlgorandUltraHonkError {}

/** The verification key is malformed or does not match the proof's circuit */
export class VerificationKeyMismatchError extends AlgorandUltraHonkError {}

/** The public inputs do not have the length the verification key declares */
export class PublicInputsLengthError extends AlgorandUltraHonkError {}

/** The proving backend could not be initialized or is no longer usable */
export class ProverUnavailableError extends AlgorandUltraHonkError {}
