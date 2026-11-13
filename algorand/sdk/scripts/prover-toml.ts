import { parse } from 'smol-toml'

/**
 * Parse a `Prover.toml`.
 *
 * Noir's TOML allows integers wider than JavaScript numbers, and its sample
 * witnesses contain them (for example `withdraw_recipient`). Quote every bare
 * integer before parsing, then convert the resulting strings at the call site.
 */
export function parseProverToml(text: string): Record<string, unknown> {
  return parse(quoteBareIntegers(text)) as Record<string, unknown>
}

function quoteBareIntegers(text: string): string {
  let out = ''
  let index = 0
  let quote: string | undefined

  while (index < text.length) {
    const character = text[index]

    if (quote !== undefined) {
      out += character
      if (character === '\\' && quote === '"') {
        out += text[index + 1] ?? ''
        index += 2
        continue
      }
      if (character === quote) quote = undefined
      index++
      continue
    }

    if (character === '"' || character === "'") {
      quote = character
      out += character
      index++
      continue
    }

    if (character === '#') {
      const end = text.indexOf('\n', index)
      const stop = end === -1 ? text.length : end
      out += text.slice(index, stop)
      index = stop
      continue
    }

    const startsInteger =
      /[0-9]/.test(character) || (character === '-' && /[0-9]/.test(text[index + 1] ?? ''))
    if (startsInteger) {
      let end = character === '-' ? index + 1 : index
      while (end < text.length && /[0-9_]/.test(text[end])) end++

      let previous = index - 1
      while (previous >= 0 && /\s/.test(text[previous])) previous--
      const before = previous >= 0 ? text[previous] : ''
      const after = text[end] ?? ''

      // Only values, never digits inside keys (`spend_2x2`) or identifiers.
      if (
        (before === '=' || before === '[' || before === ',' || before === '') &&
        !/[A-Za-z0-9_.]/.test(after)
      ) {
        out += `"${text.slice(index, end)}"`
        index = end
        continue
      }
    }

    out += character
    index++
  }

  return out
}
