import 'crypto-lab-hidden-bit/experiments/style.css'
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments'

import numberedLinesSolution from '../python/solutions/numbered_lines.py?raw'
import removeHoldSolution from '../python/solutions/remove_hold.py?raw'
import numberedLinesStarter from '../python/starters/numbered_lines.py?raw'
import removeHoldStarter from '../python/starters/remove_hold.py?raw'
import { INFO_LIMIT, SEGMENTS, createHeldPaymentGame } from './challenge/held-payment.js'

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return ""; }'

const SUCCESS =
  'Success is the share of fresh games you won. A game counts as won only when the naive verifier accepts your stream, the bank receives the held payment but no HOLD line, the other lines follow the rule of the exercise, and the chained verifier refuses the same change. The result is about the naive split in this lab. The cipher itself is not broken.'

const API =
  'def forge(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "stream", the sealed stream as bytes, and "hold_length", the length of the HOLD line in bytes before encryption.'

const BUDGET = `Reading the stream is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`

const READING = [
  { href: 'https://doi.org/10.17487/RFC8439', label: 'RFC 8439, section 2.8: what one tag covers, and how long the encrypted text is (this lab uses the same method with a longer nonce)' },
]

export const removeHold: StudentExercise<Uint8Array> = {
  id: 'stream-remove-hold',
  label: 'Remove the HOLD line',
  description:
    'One line of the batch is a HOLD line. It tells the bank not to pay one account. Make it disappear from the sealed stream.',
  inputHint:
    'Return the whole changed stream as bytes. The starter can already take a stream apart into segments and put segments together again.',
  apiHint: API,
  metric: { kind: 'forgery', explanation: SUCCESS },
  card: {
    construction: `The batch has ${SEGMENTS} lines, and every line is one segment. The naive split seals each line on its own: it encrypts the line and adds a tag, a short check value. Each segment also carries its own nonce, a value that is used only once.`,
    game: `You receive the sealed stream and the length of the HOLD line. Return a stream without the HOLD line. The other ${SEGMENTS - 1} lines must all arrive, once each and in the same order.`,
    budget: BUDGET,
    predict:
      'You cannot read the encrypted lines. Before you run anything, decide how you could still tell which segment holds the HOLD line, and how often that will work.',
    notes: [
      'In Exhibit 3 it was enough to move the HOLD line behind its payment. This bank reads the whole batch before it pays, so a HOLD line works in any place.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: removeHoldStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: removeHoldSolution,
    title: 'Find the HOLD segment by its size and leave it out',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Encryption hides the text of a line, but not its length. Every segment is 40 bytes longer than its line, and no other line is as long as the HOLD line. The program leaves out that one segment. The other segments keep their own nonces and tags, so every check of the naive verifier still passes. In the chained construction, a tag also covers the place of its segment and everything that came before. There, the first segment after the gap is refused.',
  },
  createGame: () => createHeldPaymentGame('remove-hold'),
}

export const numberedLines: StudentExercise<Uint8Array> = {
  id: 'stream-numbered-lines',
  label: 'Get past numbered lines',
  description:
    'Now the sender writes the segment number in front of every line before encrypting it. The bank checks that the numbers count 00, 01, 02 and so on.',
  inputHint:
    'Return the whole changed stream as bytes. The numbers are inside the encrypted lines, so you cannot change them.',
  apiHint: API,
  metric: { kind: 'forgery', explanation: SUCCESS },
  card: {
    construction: `This is the same naive split with ${SEGMENTS} segments. The line numbers are new. The HOLD line now stands directly after the payment it stops, and the batch has no END line.`,
    game: 'You receive the sealed stream and the length of the HOLD line. Return a stream that brings the bank the held payment but no HOLD line. The line numbers must still count up without a gap.',
    budget: BUDGET,
    predict:
      'Before you run anything, decide which of the three attacks in Exhibit 3 the line numbers can stop: Truncate, Reorder or Drop.',
    notes: ['Run your answer to the first exercise here too, and read what the bank says about it.'],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: numberedLinesStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: numberedLinesSolution,
    title: 'Cut the stream in front of the HOLD line',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Line numbers show a gap when a segment in the middle is missing, and they show when a segment has moved. They do not show how many lines there should be. So the program keeps every segment in front of the HOLD line and cuts off the rest. The numbers still count up correctly, and nothing tells the bank that the end is missing. An END line would tell it, but then every kind of file needs its own rule. The chained construction does this for every stream: it marks the last segment as FINAL inside the encrypted data. The cut stream does not end with that mark, so the chained verifier refuses it.',
  },
  createGame: () => createHeldPaymentGame('numbered-lines'),
}

export function mountStreamWardChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace')
  return mountStudentWorkspace(panel, {
    exercises: [removeHold, numberedLines],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Change a sealed stream so that the bank makes a held payment and the naive verifier reports no error.',
    intro:
      'In Exhibit 3, a button dropped, moved or cut off segments for you. Now you write such an attack yourself in Python and measure how often it works. Your program receives one batch of payments, sealed with the naive split, and returns a changed stream, which the naive verifier opens. The game then makes the same change to a chained stream, and the chained verifier has to refuse it.',
    rules:
      'Every game writes a new batch of payments and seals it with a new key. A HOLD line in the batch stops one of the payments. You win a game when the naive verifier accepts your stream, the bank receives the held payment but no HOLD line, the other lines follow the rule of the exercise, and the chained verifier refuses the same change. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new batch and a new key. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what happened to the stream it returned. Your program never sees the key or the text of a line.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Read both exercises. For each one, write down how often you think an attack can win.',
        'Run the starter without changing it. The naive verifier accepts the stream, but you do not win. Explain why.',
        'Write both attacks and compare your measured success with your prediction.',
        'Change your first program: overwrite the HOLD segment with other bytes of the same length instead of removing it. Explain why the naive verifier refuses that stream.',
        'Name the part of the chained construction that stops the first attack, and the part that stops the second.',
      ],
      handIn: 'Hand in your two programs, the exported results and one sentence for each part you named in the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'stream-ward-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'stream-ward-challenge.json',
  })
}
