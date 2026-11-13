import { deposit, spend2x2, withdraw } from './circuits.generated.js'
import type { CircuitArtifact, CircuitName } from './types.js'

/** The circuits bundled with this package, with their committed verification keys */
export const circuits: Record<CircuitName, CircuitArtifact> = {
  deposit,
  spend_2x2: spend2x2,
  withdraw,
}
