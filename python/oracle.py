"""The Stream Ward game: one batch of payments, sealed line by line, and two ways to open it.

Every game writes a new batch and seals it with the naive split. One HOLD line in the batch
stops a payment. Your job is to change the sealed stream so that the bank pays it anyway. The
naive verifier must accept your stream, and the chained verifier must refuse the same change.

This file is a separate Python version of the two constructions on the page. It uses only the
Python standard library and the small cipher in labkit/xchacha.py.
"""

import hashlib
import secrets
from collections import namedtuple

from labkit import xchacha

EXERCISES = ("remove-hold", "numbered-lines")
INFO_LIMIT = 8
SEGMENTS = 13
HOLD_PLACES = 10
MAX_ANSWER = 16_384  # the page takes no longer answer than this
PAYMENTS = {"remove-hold": 10, "numbered-lines": 11}

DOMAIN = b"crypto-lab/stream-ward/v1"
MAGIC = b"SWv1"
CHAINED, NAIVE = 1, 2  # the byte after the magic says how a stream was sealed
NONCE = 24
START = len(MAGIC) + 1 + 24  # the magic, that byte and a 24-byte header

Payment = namedtuple("Payment", "account amount")
Batch = namedtuple("Batch", "exercise key header lines hold payment account naive chained")
Stream = namedtuple("Stream", "mode header segments")
Checks = namedtuple("Checks", "naive_accepts hold_gone rest_in_order payment_kept chained_refuses lines reason code")
Result = namedtuple("Result", "won title detail")


# ---------- The stream format ----------

def encode_stream(mode, header, segments):
    """Write a stream: its start, then every segment with its size in front."""
    body = b"".join(len(segment).to_bytes(4, "big") + segment for segment in segments)
    return MAGIC + bytes([mode]) + header + body


def decode_stream(data):
    """Take a stream apart. Bytes that do not fit the format exactly are refused."""
    if len(data) < START:
        raise ValueError("it is too short")
    if data[:4] != MAGIC or data[4] not in (CHAINED, NAIVE):
        raise ValueError("it does not begin like a Stream Ward stream")
    mode, place, segments = data[4], START, []
    while place < len(data):
        size = int.from_bytes(data[place:place + 4], "big")
        segment = data[place + 4:place + 4 + size]
        if len(data) < place + 4 or len(segment) != size or size <= (NONCE if mode == NAIVE else 0):
            raise ValueError("the size of a segment does not fit")
        segments.append(segment)
        place += 4 + size
    return Stream(mode, data[5:START], segments)


# ---------- The naive split ----------

def seal_naive(key, lines, nonces=None):
    """Every line gets its own random nonce and its own tag. Nothing says where it belongs."""
    nonces = nonces or [secrets.token_bytes(NONCE) for _ in lines]
    return [nonce + xchacha.seal(key, nonce, line.encode()) for nonce, line in zip(nonces, lines)]


def open_naive(key, stream):
    """The naive verifier. It checks every tag, but not the order or the number of the segments.

    It returns the lines it handed over, and the reason why it stopped, or None.
    """
    if stream.mode != NAIVE:
        return [], "this is not a naive stream"
    if not stream.segments:
        return [], "the stream has no segments"
    lines = []
    for index, segment in enumerate(stream.segments):
        try:
            lines.append(xchacha.unseal(key, segment[:NONCE], segment[NONCE:]).decode())
        except ValueError:
            return lines, f"the tag of segment {index} is wrong"
    return lines, None


# ---------- The chained construction ----------

def _sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def _place(chain, index):
    """The nonce and the extra authenticated data for one segment in one place."""
    number = index.to_bytes(8, "little")
    return _sha(DOMAIN, b"nonce", chain, number)[:NONCE], DOMAIN + b"seg" + number + chain


def _next(chain, index, segment):
    return _sha(DOMAIN, b"chain", chain, index.to_bytes(8, "little"), segment)


def seal_chained(key, header, lines):
    """Every tag also covers the segment's place and everything before it. The last one says FINAL."""
    chain, segments = _sha(DOMAIN, b"chain-init", header), []
    for index, line in enumerate(lines):
        nonce, aad = _place(chain, index)
        final = b"\x01" if index == len(lines) - 1 else b"\x00"
        segments.append(xchacha.seal(key, nonce, final + line.encode(), aad))
        chain = _next(chain, index, segments[-1])
    return segments


def open_chained(key, header, segments):
    """The chained verifier. It returns FINAL SEEN, or the code of the first problem."""
    if not segments:
        return "EMPTY_STREAM"
    chain = _sha(DOMAIN, b"chain-init", header)
    for index, segment in enumerate(segments):
        nonce, aad = _place(chain, index)
        try:
            inner = xchacha.unseal(key, nonce, segment, aad)
        except ValueError:
            return "SEGMENT_AUTH_FAILED"
        if inner[:1] == b"\x01":
            return "FINAL SEEN" if index == len(segments) - 1 else "TRAILING_DATA_AFTER_FINAL"
        chain = _next(chain, index, segment)
    return "TRUNCATED_STREAM"


# ---------- The batch ----------

def fresh_payments(exercise):
    """New payments to different accounts. Every account number has 4 digits."""
    accounts = secrets.SystemRandom().sample(range(1_000, 10_000), PAYMENTS[exercise])
    return [Payment(account, 1_000 + secrets.randbelow(999_000)) for account in accounts]


def make_batch(exercise, payments=None, held=None, key=None, header=None, nonces=None):
    """Write one batch and seal it both ways. Real games draw every value again."""
    payments = payments or fresh_payments(exercise)
    held = secrets.randbelow(HOLD_PLACES) if held is None else held
    key, header = key or secrets.token_bytes(32), header or secrets.token_bytes(24)

    lines = ["BATCH 2026-07-31 · Ward & Co · settlement open"]
    lines += [f"PAY   acct {account}   EUR{f'{amount:,}.00':>15}" for account, amount in payments]
    stop = f"HOLD  acct {payments[held].account}   fraud review — do not release"
    if exercise == "remove-hold":  # the HOLD line stands directly before its payment
        hold, payment = held + 1, held + 2
        lines.insert(hold, stop)
        lines.append(f"END BATCH · {len(payments)} payments · EUR {sum(p.amount for p in payments):,}.00")
    else:  # it stands directly after its payment, and every line starts with its number
        hold, payment = held + 2, held + 1
        lines.insert(hold, stop)
        lines = [f"{index:02d} {line}" for index, line in enumerate(lines)]
    return Batch(exercise, key, header, lines, hold, payment, payments[held].account,
                 seal_naive(key, lines, nonces), seal_chained(key, header, lines))


# ---------- Who wins ----------

def check(answer, batch):
    """Open the returned stream with both verifiers and decide each win condition on its own."""
    try:
        stream = decode_stream(answer)
    except ValueError as error:
        return Checks(False, False, False, False, True, [], f"the stream cannot be read, because {error}", "UNREADABLE")
    lines, reason = open_naive(batch.key, stream)

    # Make the same change to the chained stream: the same segments in the same places. Any other
    # segment stays as it is, but without its nonce, because the chained verifier computes the nonce itself.
    same = stream.segments
    if stream.mode == NAIVE:
        same = [batch.chained[batch.naive.index(s)] if s in batch.naive else s[NONCE:] for s in same]
    code = open_chained(batch.key, stream.header, same)

    hold = batch.lines[batch.hold]
    if batch.exercise == "remove-hold":
        in_order = [line for line in lines if line != hold] == [line for line in batch.lines if line != hold]
    else:
        in_order = all(line.startswith(f"{index:02d} ") for index, line in enumerate(lines))
    return Checks(reason is None, hold not in lines, in_order, batch.lines[batch.payment] in lines,
                  code != "FINAL SEEN", lines, reason, code)


def judge(answer, batch):
    """Decide one game and name the first thing that went wrong."""
    result, account = check(answer, batch), batch.account
    if not result.naive_accepts:
        return Result(False, "The naive verifier refused this stream", result.reason)
    if not result.hold_gone:
        return Result(False, "Accepted, but the HOLD line is still there", f"the bank stopped the payment to account {account}")
    if not result.rest_in_order and batch.exercise == "remove-hold":
        return Result(False, "Accepted, but other lines changed too", f"the other {SEGMENTS - 1} lines must all arrive, once each and in the same order")
    if not result.rest_in_order:
        index = next(i for i, line in enumerate(result.lines) if not line.startswith(f"{i:02d} "))
        return Result(False, "The bank saw a wrong line number", f"segment {index} carries the line number {result.lines[index][:2]}")
    if not result.payment_kept:
        return Result(False, "Accepted, but the held payment is gone too", f"the bank did not read a payment to account {account}")
    if not result.chained_refuses:
        return Result(False, "Both verifiers accepted this change", "the chained verifier must refuse it")
    return Result(True, "The bank makes the held payment", f"account {account}; the chained verifier refused the same change: {result.code}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, batch=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._batch = batch or make_batch(exercise)
        self._calls = 0

    def info(self, argument=None):
        """The sealed stream, and the length of the HOLD line in bytes before it was encrypted."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        if argument not in (None, [], ()):
            raise TypeError("call oracle.info() with nothing between the parentheses")
        batch = self._batch
        return {"stream": encode_stream(NAIVE, batch.header, batch.naive), "hold_length": len(batch.lines[batch.hold].encode())}

    def finish(self, answer):
        if isinstance(answer, (list, tuple)):
            raise TypeError("forge(oracle) must return one stream as bytes; use join_stream(start, segments) to put the segments together")
        if not isinstance(answer, (bytes, bytearray, memoryview)):
            raise TypeError("forge(oracle) must return the whole changed stream as bytes")
        if len(bytes(answer)) > MAX_ANSWER:
            raise ValueError(f"forge(oracle) must return at most {MAX_ANSWER:,} bytes")
        return judge(bytes(answer), self._batch)


def create_game(exercise):
    return Game(exercise)
