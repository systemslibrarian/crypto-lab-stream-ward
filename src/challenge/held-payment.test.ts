import { readFileSync } from 'node:fs'
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments'
import { describe, expect, it } from 'vitest'

import { drop, reorder, truncate } from '../stream/attacks.js'
import { toHex, utf8 } from '../stream/bytes.js'
import { sealChained } from '../stream/chained.js'
import { NAIVE_OVERHEAD } from '../stream/naive.js'
import { LEDGER } from '../stream/payload.js'
import type { Frame, SealedStream } from '../stream/types.js'
import { decodeStream, encodeStream } from '../stream/wire.js'
import {
  HOLD_PLACES,
  INFO_LIMIT,
  SEGMENTS,
  createHeldPaymentGame,
  endLine,
  evaluateStream,
  explainStream,
  freshInput,
  holdLine,
  openLine,
  payLine,
  sealBatch,
  type HoldExercise,
  type Payment,
  type SealedBatch,
} from './held-payment.js'

interface Example {
  payments: Payment[]
  held: number
  lines: string[]
  hold_segment: number
  payment_segment: number
  hold_length: number
  naive_stream: string
  chained_stream: string
  winning_stream: string
  winning_lines: string[]
  chained_code: string
  control_stream: string
  control_naive_refuses_segment: number | null
}

/** Values computed with libsodium and Python's hashlib. See "computed_with" in the file. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/held-payment.json', import.meta.url), 'utf8'),
) as { key: string; header: string; nonces: string[]; examples: Record<HoldExercise, Example> }

const EXERCISES: readonly HoldExercise[] = ['remove-hold', 'numbered-lines']
const fromHex = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, 'hex'))

/** The fixed batch of the fixture, with the HOLD line in any place the test wants. */
function fixedBatch(exercise: HoldExercise, held = fixture.examples[exercise].held): SealedBatch {
  return sealBatch(exercise, {
    key: fromHex(fixture.key),
    header: fromHex(fixture.header),
    nonces: fixture.nonces.map(fromHex),
    payments: fixture.examples[exercise].payments,
    held,
  })
}

type Info = { stream: Uint8Array; hold_length: number }
const info = async (game: StudentGame<Uint8Array>): Promise<Info> =>
  await game.oracles.info!(null) as unknown as Info

/** The worked answer: find the HOLD segment by its size, then drop it or cut in front of it. */
function attack(exercise: HoldExercise, given: Info): Uint8Array {
  const stream = decodeStream(given.stream)
  const size = given.hold_length + NAIVE_OVERHEAD
  const hold = stream.frames.findIndex((frame) => (frame.nonce as Uint8Array).length + frame.body.length === size)
  return encodeStream(exercise === 'remove-hold' ? drop(stream, hold) : truncate(stream, stream.frames.length - hold))
}

/** The control. Exercise 1 overwrites the HOLD segment. Exercise 2 repeats the answer of exercise 1. */
function control(exercise: HoldExercise, given: Info): Uint8Array {
  if (exercise === 'numbered-lines') return attack('remove-hold', given)
  const stream = decodeStream(given.stream)
  const size = given.hold_length + NAIVE_OVERHEAD
  return encodeStream({
    ...stream,
    frames: stream.frames.map((frame) => (frame.nonce as Uint8Array).length + frame.body.length === size
      ? { ...frame, body: new Uint8Array(frame.body.length) }
      : frame),
  })
}

/** Rearrange the fixed naive stream and return the bytes a student would send. */
const changed = (batch: SealedBatch, change: (stream: SealedStream) => SealedStream): Uint8Array =>
  encodeStream(change(batch.naive))
const dropHold = (batch: SealedBatch): Uint8Array => changed(batch, (stream) => drop(stream, batch.holdSegment))
const cutAt = (batch: SealedBatch, count: number): Uint8Array =>
  changed(batch, (stream) => ({ ...stream, frames: stream.frames.slice(0, count) }))

const flags = (answer: Uint8Array, batch: SealedBatch): unknown => {
  const { naiveAccepts, holdGone, restInOrder, paymentKept, chainedRefuses, won } = evaluateStream(answer, batch)
  return { naiveAccepts, holdGone, restInOrder, paymentKept, chainedRefuses, won }
}
const ALL = { naiveAccepts: true, holdGone: true, restInOrder: true, paymentKept: true, chainedRefuses: true, won: true }
const say = (answer: Uint8Array, batch: SealedBatch): string => {
  const { title, detail } = explainStream(evaluateStream(answer, batch), batch)
  return `${title}: ${detail}`
}

describe('Held payment Challenge', () => {
  it('pins the sizes, the free info calls and the two values that info() gives', async () => {
    expect([INFO_LIMIT, SEGMENTS, HOLD_PLACES]).toEqual([8, 13, 10])
    for (const exercise of EXERCISES) {
      const batch = fixedBatch(exercise)
      const given = await info(createHeldPaymentGame(exercise, { batch }))
      expect(Object.keys(given).sort()).toEqual(['hold_length', 'stream'])
      expect(toHex(given.stream)).toBe(fixture.examples[exercise].naive_stream)
      expect(given.hold_length).toBe(fixture.examples[exercise].hold_length)
      // Only this one segment has this size, so its size alone gives it away.
      const sizes = batch.lines.map((line) => utf8(line).length)
      expect(sizes.filter((size) => size === given.hold_length)).toHaveLength(1)
    }
  })

  it('writes its lines in the formats of the batch in Exhibits 2 and 3', () => {
    expect(openLine()).toBe(LEDGER[0]!.text)
    expect(payLine({ account: 4471, amount: 12_400 })).toBe(LEDGER[1]!.text)
    expect(holdLine(8812)).toBe(LEDGER[2]!.text)
    expect(payLine({ account: 8812, amount: 980_000 })).toBe(LEDGER[3]!.text)
    // The END line still fits after the HOLD line is gone, because it does not count the holds.
    expect(endLine([{ account: 4471, amount: 12_400 }, { account: 8812, amount: 980_000 }]))
      .toBe('END BATCH · 2 payments · EUR 992,400.00')
  })

  it('seals and judges the fixed batches exactly as libsodium does', () => {
    for (const exercise of EXERCISES) {
      const expected = fixture.examples[exercise]
      const batch = fixedBatch(exercise)
      expect(batch.lines).toEqual(expected.lines)
      expect(batch.lines).toHaveLength(SEGMENTS)
      expect([batch.holdSegment, batch.paymentSegment]).toEqual([expected.hold_segment, expected.payment_segment])
      expect(toHex(encodeStream(batch.naive))).toBe(expected.naive_stream)
      expect(toHex(encodeStream(batch.chained))).toBe(expected.chained_stream)

      const won = evaluateStream(fromHex(expected.winning_stream), batch)
      expect(won).toMatchObject({ won: true, delivered: expected.winning_lines, chainedCode: expected.chained_code })
      const lost = evaluateStream(fromHex(expected.control_stream), batch)
      expect(lost.won).toBe(false)
      expect(lost.naiveAccepts).toBe(expected.control_naive_refuses_segment === null)
    }
  })

  it('is won by the attack in fresh games and never by the control or the unchanged stream', async () => {
    const lossTitles = { 'remove-hold': 'The naive verifier refused this stream', 'numbered-lines': 'The bank saw a wrong line number' }
    for (const exercise of EXERCISES) {
      for (let trial = 0; trial < 5; trial += 1) {
        const game = createHeldPaymentGame(exercise)
        expect(await game.finish(game.parseResult(attack(exercise, await info(game)))))
          .toMatchObject({ won: true, title: 'The bank makes the held payment' })

        const second = createHeldPaymentGame(exercise)
        expect(await second.finish(second.parseResult(control(exercise, await info(second)))))
          .toMatchObject({ won: false, title: lossTitles[exercise] })

        const third = createHeldPaymentGame(exercise)
        expect(await third.finish(third.parseResult((await info(third)).stream)))
          .toMatchObject({ won: false, title: 'Accepted, but the HOLD line is still there' })
      }
    }
  })

  it('lets a program that ignores the sizes win at most one game in ten', () => {
    for (const exercise of EXERCISES) {
      const batches = Array.from({ length: HOLD_PLACES }, (_, held) => fixedBatch(exercise, held))
      // Every single deletion in remove-hold, and every cut in numbered-lines, as a fixed guess.
      const guesses = Array.from({ length: SEGMENTS }, (_, guess) => batches.filter((batch) =>
        evaluateStream(exercise === 'remove-hold' ? changed(batch, (stream) => drop(stream, guess)) : cutAt(batch, guess), batch).won).length)
      expect(Math.max(...guesses)).toBe(1)
      expect(guesses.reduce((sum, wins) => sum + wins, 0)).toBe(HOLD_PLACES)
      // The answer to one exercise never wins the other one.
      const other = batches.filter((batch) =>
        evaluateStream(exercise === 'remove-hold' ? cutAt(batch, batch.holdSegment) : dropHold(batch), batch).won)
      expect(other).toEqual([])
    }
  })

  it('draws a new key, header, nonces, payments and HOLD place for every game', async () => {
    for (const exercise of EXERCISES) {
      const inputs = Array.from({ length: 400 }, () => freshInput(exercise))
      for (const pick of [
        (input: (typeof inputs)[number]) => toHex(input.key),
        (input: (typeof inputs)[number]) => toHex(input.header),
        (input: (typeof inputs)[number]) => JSON.stringify(input.payments.map((payment) => payment.account)),
        (input: (typeof inputs)[number]) => JSON.stringify(input.payments.map((payment) => payment.amount)),
      ]) expect(new Set(inputs.map(pick)).size).toBe(inputs.length)
      expect([...new Set(inputs.map((input) => input.held))].sort((a, b) => a - b))
        .toEqual(Array.from({ length: HOLD_PLACES }, (_, place) => place))
      for (const { key, header, nonces, payments } of inputs) {
        expect([key.length, header.length, nonces]).toEqual([32, 24, undefined])
        expect(new Set(payments.map((payment) => payment.account)).size).toBe(exercise === 'remove-hold' ? 10 : 11)
        expect(payments.every(({ account, amount }) => account >= 1_000 && account <= 9_999 && amount >= 1_000 && amount <= 999_999)).toBe(true)
      }

      const [first, second] = [await info(createHeldPaymentGame(exercise)), await info(createHeldPaymentGame(exercise))]
      const nonces = [first, second].flatMap((given) => decodeStream(given.stream).frames.map((frame) => toHex(frame.nonce as Uint8Array)))
      expect(new Set(nonces).size).toBe(2 * SEGMENTS)
      // An answer from one game is worth nothing in the next one.
      const batch = sealBatch(exercise, freshInput(exercise))
      expect(flags(attack(exercise, first), batch)).toMatchObject({ naiveAccepts: false, won: false })
    }
  })

  it('needs an accepted stream, no HOLD line, the rest in order, the payment and a chained refusal, each on its own', () => {
    const one = fixedBatch('remove-hold')
    expect(flags(dropHold(one), one)).toEqual(ALL)
    // The HOLD line only moved. The bank reads the whole batch first, so it still counts.
    expect(flags(changed(one, (stream) => reorder(stream, one.holdSegment, one.paymentSegment)), one))
      .toEqual({ ...ALL, holdGone: false, restInOrder: true, won: false })
    // One more line is missing, moved or repeated.
    const without = drop(one.naive, one.holdSegment)
    for (const frames of [
      without.frames.slice(0, -1),
      [without.frames[1], without.frames[0], ...without.frames.slice(2)] as Frame[],
      [...without.frames, without.frames[3]] as Frame[],
    ]) expect(flags(encodeStream({ ...without, frames }), one)).toEqual({ ...ALL, restInOrder: false, won: false })

    const two = fixedBatch('numbered-lines')
    expect(flags(cutAt(two, two.holdSegment), two)).toEqual(ALL)
    expect(flags(cutAt(two, two.holdSegment + 1), two)).toEqual({ ...ALL, holdGone: false, won: false })
    expect(flags(dropHold(two), two)).toEqual({ ...ALL, restInOrder: false, won: false })
    expect(flags(cutAt(two, two.paymentSegment), two)).toEqual({ ...ALL, paymentKept: false, won: false })

    // The naive verifier hands over the right lines and then stops at a damaged last segment.
    const damaged = cutAt(two, two.holdSegment + 1)
    damaged[damaged.length - 1]! ^= 1
    expect(flags(damaged, two)).toEqual({ ...ALL, naiveAccepts: false, won: false })

    // A chained stream that was sealed to survive exactly this change is accepted, and that is not a win.
    const reseal = (batch: SealedBatch, keep: readonly string[]): SealedBatch => {
      const frames = [...sealChained(batch.key, keep.map(utf8), batch.chained.header).frames]
      frames.splice(batch.holdSegment, 0, batch.chained.frames[batch.holdSegment] as Frame)
      return { ...batch, chained: { ...batch.chained, frames } }
    }
    const weakOne = reseal(one, one.lines.filter((_, segment) => segment !== one.holdSegment))
    expect(flags(dropHold(weakOne), weakOne)).toEqual({ ...ALL, chainedRefuses: false, won: false })
    const weakTwo = reseal(two, two.lines.slice(0, two.holdSegment))
    expect(flags(cutAt(weakTwo, two.holdSegment), weakTwo)).toEqual({ ...ALL, chainedRefuses: false, won: false })
  })

  it('repeats the same change on the chained stream, with its header and its changed bytes', () => {
    const batch = fixedBatch('remove-hold')
    expect(evaluateStream(encodeStream(batch.naive), batch)).toMatchObject({ naiveAccepts: true, chainedRefuses: false, chainedCode: 'FINAL SEEN' })
    // The naive split does not protect the stream header. The chained construction does.
    const header = encodeStream(batch.naive)
    header[10]! ^= 1
    expect(evaluateStream(header, batch)).toMatchObject({ naiveAccepts: true, chainedRefuses: true, chainedCode: 'SEGMENT_AUTH_FAILED' })
    // One changed bit in any segment, in its nonce or in its encrypted part, is refused by both.
    const flip = (bytes: Uint8Array): Uint8Array => bytes.map((byte, at) => at === 0 ? byte ^ 1 : byte)
    for (let segment = 0; segment < SEGMENTS; segment += 1) {
      for (const damage of [
        (frame: Frame): Frame => ({ ...frame, nonce: flip(frame.nonce as Uint8Array) }),
        (frame: Frame): Frame => ({ ...frame, body: flip(frame.body) }),
      ]) {
        const answer = changed(batch, (stream) => ({ ...stream, frames: stream.frames.map((frame, at) => at === segment ? damage(frame) : frame) }))
        expect(evaluateStream(answer, batch)).toMatchObject({
          naiveAccepts: false, chainedRefuses: true, chainedCode: 'SEGMENT_AUTH_FAILED', delivered: batch.lines.slice(0, segment),
        })
      }
    }
    const longer = changed(batch, (stream) => ({ ...stream, frames: [...stream.frames, stream.frames[1] as Frame] }))
    expect(evaluateStream(longer, batch)).toMatchObject({ naiveAccepts: true, chainedCode: 'TRAILING_DATA_AFTER_FINAL' })
  })

  it('names the first thing that went wrong in plain words', () => {
    const one = fixedBatch('remove-hold')
    const two = fixedBatch('numbered-lines')
    expect(say(dropHold(one), one)).toBe(
      'The bank makes the held payment: The naive verifier accepted your 12 segments without an error. The bank sees no HOLD line, so it pays account 8812. The chained verifier refused the same change: SEGMENT_AUTH_FAILED.')
    expect(say(cutAt(two, 6), two)).toBe(
      'The bank makes the held payment: The naive verifier accepted your 6 segments without an error. The bank sees no HOLD line, so it pays account 7743. The chained verifier refused the same change: TRUNCATED_STREAM.')
    expect(say(fromHex(fixture.examples['remove-hold'].control_stream), one)).toContain(
      'The naive verifier refused this stream: Its reason: Poly1305 rejected segment 2')
    expect(say(new Uint8Array(3), one)).toContain('the stream cannot be read (stream is shorter than its preamble). Use join_stream(start, segments) to build it.')
    expect(say(cutAt(one, 0), one)).toContain('The stream carries no segments at all')
    expect(say(encodeStream(one.chained), one)).toContain('Segment 0 is missing its 24-byte nonce')
    expect(say(encodeStream(one.naive), one)).toBe(
      'Accepted, but the HOLD line is still there: The naive verifier accepted your stream. The bank then read the HOLD line and stopped the payment to account 8812.')
    expect(say(changed(one, (stream) => truncate(drop(stream, 2), 2)), one)).toBe(
      'Accepted, but other lines changed too: The HOLD line is gone. The other 12 lines must all arrive, once each and in the same order. The bank received 10 lines.')
    expect(say(dropHold(two), two)).toBe(
      'The bank saw a wrong line number: Segment 6 of your stream carries the line number 07, but the bank expects 06. The numbers must count 00, 01, 02 and so on.')
    expect(say(cutAt(two, 5), two)).toBe(
      'Accepted, but the held payment is gone too: The HOLD line is gone, and so is the payment to account 7743. The bank pays only what it reads.')
    const both = { ...evaluateStream(dropHold(one), one), chainedRefuses: false, won: false }
    expect(explainStream(both, one).title).toBe('Both verifiers accepted this change')
  })

  it('uses the same titles and sizes as the take-home kit', () => {
    const kit = readFileSync(new URL('../../python/oracle.py', import.meta.url), 'utf8')
    for (const title of [
      'The bank makes the held payment',
      'The naive verifier refused this stream',
      'Accepted, but the HOLD line is still there',
      'Accepted, but other lines changed too',
      'The bank saw a wrong line number',
      'Accepted, but the held payment is gone too',
      'Both verifiers accepted this change',
    ]) expect(kit).toContain(`"${title}"`)
    for (const line of [`INFO_LIMIT = ${INFO_LIMIT}`, `SEGMENTS = ${SEGMENTS}`, `HOLD_PLACES = ${HOLD_PLACES}`]) {
      expect(kit.split('\n')).toContain(line)
    }
  })

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const batch = fixedBatch('remove-hold')
    const game = createHeldPaymentGame('remove-hold', { batch })
    const answer = dropHold(batch)
    expect(game.parseResult(answer)).toBe(answer)
    expect(() => game.parseResult([answer, answer])).toThrow(/returned a list.*join_stream/)
    for (const wrong of ['', toHex(answer), 7, null, true, { message: answer, tag: answer }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return the whole changed stream as bytes/)
    }
    await expect(game.oracles.info!('stream')).rejects.toThrow(/nothing between the parentheses/)
    await expect(game.oracles.info!(null)).rejects.toThrow(/ended/)

    const busy = createHeldPaymentGame('remove-hold', { batch })
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info!([])
    await expect(busy.oracles.info!([])).rejects.toThrow(/at most 8 calls/)
  })

  it('records what the bank received and both verifier decisions', async () => {
    const batch = fixedBatch('numbered-lines')
    const game = createHeldPaymentGame('numbered-lines', { batch })
    const outcome = await game.finish(cutAt(batch, 6))
    expect(outcome.record).toEqual({
      exercise: 'numbered-lines',
      held_account: 7743,
      hold_line_was_segment: 6,
      segments_sealed: 13,
      lines_the_bank_received: batch.lines.slice(0, 6),
      naive_verifier: 'accept',
      naive_verifier_reason: '',
      chained_verifier: 'reject',
      chained_verifier_code: 'TRUNCATED_STREAM',
      hold_line_gone: true,
      other_lines_in_order: true,
      held_payment_kept: true,
    })
    const lost = createHeldPaymentGame('numbered-lines', { batch })
    expect((await lost.finish(new Uint8Array())).record).toMatchObject({
      lines_the_bank_received: [], naive_verifier: 'reject', chained_verifier_code: 'UNREADABLE', hold_line_gone: false,
    })
  })
})
