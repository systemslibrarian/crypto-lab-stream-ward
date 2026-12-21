/**
 * Challenge game: get a held payment past the naive split.
 *
 * Every game writes a new settlement batch and seals it with the lab's own naive split, one
 * line per segment. The student receives the sealed stream and returns a changed one. The
 * lab's real naive verifier opens it, and the bank reads what that verifier delivers.
 *
 * The same lines are also sealed with the chained construction. The change the student made is
 * repeated there, and the lab's real chained verifier has to refuse it. Nothing here
 * re-implements either construction or the wire format.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments'

import { bytesEqual, fromUtf8, randomBytes, utf8 } from '../stream/bytes.js'
import { HEADER_BYTES, openChained, sealChained } from '../stream/chained.js'
import { openNaive, sealNaive } from '../stream/naive.js'
import { LEDGER, type PayloadLine } from '../stream/payload.js'
import type { Frame, SealedStream } from '../stream/types.js'
import { decodeStream, encodeStream, WireFormatError } from '../stream/wire.js'

/**
 * remove-hold: the HOLD line stands directly before its payment, and an END line closes the batch.
 * numbered-lines: every line starts with its segment number, the HOLD line stands directly after
 * its payment, and there is no END line.
 */
export type HoldExercise = 'remove-hold' | 'numbered-lines'

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8
/** Every stream has this many segments. */
export const SEGMENTS = 13
/** The HOLD line can stand in this many places, so one blind guess wins at most 1 game in 10. */
export const HOLD_PLACES = 10

/** Payments per batch. The rest of the 13 lines are BATCH, HOLD and, in remove-hold, END. */
const PAYMENTS: Readonly<Record<HoldExercise, number>> = { 'remove-hold': 10, 'numbered-lines': 11 }

export interface Payment {
  readonly account: number
  /** Whole euros. */
  readonly amount: number
}

/** Everything that is new in a game. Tests pass fixed values instead. */
export interface BatchInput {
  readonly key: Uint8Array
  readonly header: Uint8Array
  readonly payments: readonly Payment[]
  /** Which payment the HOLD line stops, counted from 0. */
  readonly held: number
  /** Test seam. Without it, the naive split draws its own random nonces. */
  readonly nonces?: readonly Uint8Array[]
}

/** One batch, sealed both ways under the same key and header. */
export interface SealedBatch {
  readonly exercise: HoldExercise
  readonly key: Uint8Array
  readonly lines: readonly string[]
  /** The place of the HOLD line, counted from 0 like the segments on the page. */
  readonly holdSegment: number
  /** The place of the payment that the HOLD line stops. */
  readonly paymentSegment: number
  readonly account: number
  readonly naive: SealedStream
  readonly chained: SealedStream
}

/**
 * The five win conditions, each decided on its own. The three about lines look at every line that
 * the naive verifier handed over, even when it stopped with an error later in the stream.
 */
export interface HoldEvaluation {
  /** The naive verifier accepted the whole returned stream. */
  readonly naiveAccepts: boolean
  /** The bank received no HOLD line. */
  readonly holdGone: boolean
  /**
   * remove-hold: every other line arrived, once and in the same order.
   * numbered-lines: the line numbers count 00, 01, 02 and so on.
   */
  readonly restInOrder: boolean
  /** The payment that the HOLD line stops arrived. */
  readonly paymentKept: boolean
  /** The chained verifier refused the same change. */
  readonly chainedRefuses: boolean
  readonly won: boolean
  /** The lines that the naive verifier handed over. */
  readonly delivered: readonly string[]
  /** Why the naive verifier refused the stream, in the lab's own words. */
  readonly naiveReason: string
  /** The chained verifier's own code, FINAL SEEN when it accepted the change, or UNREADABLE. */
  readonly chainedCode: string
}

const euros = (amount: number): string => amount.toLocaleString('en-US', { minimumFractionDigits: 2 })
const lineNumber = (segment: number): string => String(segment).padStart(2, '0')

/** The line formats of the batch in Exhibits 2 and 3. */
export const openLine = (): string => (LEDGER[0] as PayloadLine).text
export const payLine = (payment: Payment): string =>
  `PAY   acct ${payment.account}   EUR${euros(payment.amount).padStart(15)}`
export const holdLine = (account: number): string => `HOLD  acct ${account}   fraud review — do not release`
/** Unlike the page's END line, this one does not count the holds. */
export const endLine = (payments: readonly Payment[]): string =>
  `END BATCH · ${payments.length} payments · EUR ${euros(payments.reduce((sum, payment) => sum + payment.amount, 0))}`

/** A fair random whole number from 0 up to, but not including, `limit`. */
function randomBelow(limit: number): number {
  const fair = 2 ** 32 - (2 ** 32 % limit)
  for (;;) {
    const value = globalThis.crypto.getRandomValues(new Uint32Array(1))[0] as number
    if (value < fair) return value % limit
  }
}

/** A new key, a new header, new payments and a new place for the HOLD line. */
export function freshInput(exercise: HoldExercise): BatchInput {
  const accounts = new Set<number>()
  while (accounts.size < PAYMENTS[exercise]) accounts.add(1_000 + randomBelow(9_000))
  return {
    key: randomBytes(32),
    header: randomBytes(HEADER_BYTES),
    payments: [...accounts].map((account) => ({ account, amount: 1_000 + randomBelow(999_000) })),
    held: randomBelow(HOLD_PLACES),
  }
}

/** Write the lines of one batch and seal them with both of the lab's constructions. */
export function sealBatch(exercise: HoldExercise, input: BatchInput): SealedBatch {
  const { key, header, payments, held } = input
  const { account } = payments[held] as Payment
  const paid = payments.map(payLine)
  const hold = holdLine(account)

  const lines = exercise === 'remove-hold'
    ? [openLine(), ...paid.slice(0, held), hold, ...paid.slice(held), endLine(payments)]
    : [openLine(), ...paid.slice(0, held + 1), hold, ...paid.slice(held + 1)]
      .map((line, segment) => `${lineNumber(segment)} ${line}`)
  const place = (text: string): number => lines.findIndex((line) => line.endsWith(text))

  const segments = lines.map(utf8)
  return {
    exercise,
    key,
    lines,
    holdSegment: place(hold),
    paymentSegment: place(paid[held] as string),
    account,
    naive: sealNaive(key, segments, header, input.nonces),
    chained: sealChained(key, segments, header),
  }
}

/**
 * Make the same change to the chained stream: every returned segment is replaced by the chained
 * segment that was sealed in the same place. A segment that is not one of the originals stays as it is.
 */
function sameChange(returned: SealedStream, batch: SealedBatch): SealedStream {
  const place = (frame: Frame): number =>
    batch.naive.frames.findIndex((sealed) =>
      bytesEqual(sealed.nonce as Uint8Array, frame.nonce ?? new Uint8Array()) && bytesEqual(sealed.body, frame.body))
  return {
    ...batch.chained,
    header: returned.header,
    frames: returned.frames.map((frame) => batch.chained.frames[place(frame)] ?? frame),
  }
}

/** Open the returned stream with both of the lab's verifiers and decide each win condition. */
export function evaluateStream(answer: Uint8Array, batch: SealedBatch): HoldEvaluation {
  let returned: SealedStream
  try {
    returned = decodeStream(answer)
  } catch (error) {
    if (!(error instanceof WireFormatError)) throw error
    return {
      naiveAccepts: false, holdGone: false, restInOrder: false, paymentKept: false, chainedRefuses: true, won: false,
      delivered: [], naiveReason: `the stream cannot be read (${error.message}). Use join_stream(start, segments) to build it.`, chainedCode: 'UNREADABLE',
    }
  }
  const naive = openNaive(batch.key, returned)
  const chained = openChained(batch.key, sameChange(returned, batch)).result

  const delivered = (naive.ok ? naive.segments : naive.releasedBeforeAbort).map(fromUtf8)
  const isHold = (line: string): boolean => line === batch.lines[batch.holdSegment]
  const others = (lines: readonly string[]): string => lines.filter((line) => !isHold(line)).join('\n')

  const naiveAccepts = naive.ok
  const holdGone = !delivered.some(isHold)
  const restInOrder = batch.exercise === 'remove-hold'
    ? others(delivered) === others(batch.lines)
    : delivered.every((line, segment) => line.startsWith(`${lineNumber(segment)} `))
  const paymentKept = delivered.some((line) => line === batch.lines[batch.paymentSegment])
  const chainedRefuses = !chained.ok
  return {
    naiveAccepts,
    holdGone,
    restInOrder,
    paymentKept,
    chainedRefuses,
    won: naiveAccepts && holdGone && restInOrder && paymentKept && chainedRefuses,
    delivered,
    naiveReason: naive.ok ? '' : naive.reason,
    chainedCode: chained.ok ? 'FINAL SEEN' : chained.code,
  }
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainStream(
  result: HoldEvaluation,
  batch: SealedBatch,
): { readonly title: string; readonly detail: string } {
  const { delivered } = result
  if (result.won) {
    return {
      title: 'The bank makes the held payment',
      detail: `The naive verifier accepted your ${delivered.length} segments without an error. The bank sees no HOLD line, so it pays account ${batch.account}. The chained verifier refused the same change: ${result.chainedCode}.`,
    }
  }
  if (!result.naiveAccepts) {
    return { title: 'The naive verifier refused this stream', detail: `Its reason: ${result.naiveReason}` }
  }
  if (!result.holdGone) {
    return {
      title: 'Accepted, but the HOLD line is still there',
      detail: `The naive verifier accepted your stream. The bank then read the HOLD line and stopped the payment to account ${batch.account}.`,
    }
  }
  if (!result.restInOrder && batch.exercise === 'remove-hold') {
    return {
      title: 'Accepted, but other lines changed too',
      detail: `The HOLD line is gone. The other ${SEGMENTS - 1} lines must all arrive, once each and in the same order. The bank received ${delivered.length} lines.`,
    }
  }
  if (!result.restInOrder) {
    const wrong = delivered.findIndex((line, segment) => !line.startsWith(`${lineNumber(segment)} `))
    return {
      title: 'The bank saw a wrong line number',
      detail: `Segment ${wrong} of your stream carries the line number ${(delivered[wrong] as string).slice(0, 2)}, but the bank expects ${lineNumber(wrong)}. The numbers must count 00, 01, 02 and so on.`,
    }
  }
  if (!result.paymentKept) {
    return {
      title: 'Accepted, but the held payment is gone too',
      detail: `The HOLD line is gone, and so is the payment to account ${batch.account}. The bank pays only what it reads.`,
    }
  }
  return {
    title: 'Both verifiers accepted this change',
    detail: 'The attack must work only against the naive split. The chained verifier has to refuse the same change.',
  }
}

function readAnswer(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) return raw
  if (Array.isArray(raw)) {
    throw new Error('forge(oracle) must return one stream as bytes, but it returned a list. Use join_stream(start, segments) to put the segments together.')
  }
  throw new Error('forge(oracle) must return the whole changed stream as bytes.')
}

export interface HeldPaymentOptions {
  /** A fixed batch for tests. Real games always write a new one. */
  readonly batch?: SealedBatch
}

/** One fresh game for the browser Challenge. */
export function createHeldPaymentGame(
  exercise: HoldExercise,
  options: HeldPaymentOptions = {},
): StudentGame<Uint8Array> {
  const batch = options.batch ?? sealBatch(exercise, freshInput(exercise))
  const info: WireValue = {
    stream: encodeStream(batch.naive),
    hold_length: utf8(batch.lines[batch.holdSegment] as string).length,
  }

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0)
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.')
          return info
        },
      },
    },
    parseResult: readAnswer,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateStream(answer, batch)
      return {
        won: result.won,
        ...explainStream(result, batch),
        record: {
          exercise: batch.exercise,
          held_account: batch.account,
          hold_line_was_segment: batch.holdSegment,
          segments_sealed: batch.lines.length,
          lines_the_bank_received: [...result.delivered],
          naive_verifier: result.naiveAccepts ? 'accept' : 'reject',
          naive_verifier_reason: result.naiveReason,
          chained_verifier: result.chainedRefuses ? 'reject' : 'accept',
          chained_verifier_code: result.chainedCode,
          hold_line_gone: result.holdGone,
          other_lines_in_order: result.restInOrder,
          held_payment_kept: result.paymentKept,
        },
      }
    },
  })
}
