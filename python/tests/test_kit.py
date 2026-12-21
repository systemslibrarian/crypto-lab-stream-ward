"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import xchacha  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "held-payment.json").read_text(encoding="utf-8"))
FILES = {"remove-hold": "remove_hold.py", "numbered-lines": "numbered_lines.py"}
# The control changes the one line that matters in each solution.
CONTROLS = {
    # Overwrite the HOLD segment instead of leaving it out.
    "remove-hold": ("[segment for segment in segments if len(segment) != hold_size]",
                    "[segment if len(segment) != hold_size else bytes(len(segment)) for segment in segments]",
                    "The naive verifier refused this stream"),
    # Leave out only the HOLD segment, which was the answer to the first exercise.
    "numbered-lines": ("segments[:hold]", "segments[:hold] + segments[hold + 1:]",
                       "The bank saw a wrong line number"),
}


def fixture_batch(exercise):
    row = FIXTURE["examples"][exercise]
    return oracle.make_batch(
        exercise,
        payments=[oracle.Payment(p["account"], p["amount"]) for p in row["payments"]],
        held=row["held"],
        key=bytes.fromhex(FIXTURE["key"]),
        header=bytes.fromhex(FIXTURE["header"]),
        nonces=[bytes.fromhex(nonce) for nonce in FIXTURE["nonces"]],
    )


class CipherTests(unittest.TestCase):
    def test_the_published_examples_are_reproduced(self):
        row = {name: bytes.fromhex(value) for name, value in FIXTURE["published"]["aead"].items() if name != "where"}
        self.assertEqual(xchacha.seal(row["key"], row["nonce"], row["plaintext"], row["aad"]), row["sealed"])
        self.assertEqual(xchacha.unseal(row["key"], row["nonce"], row["sealed"], row["aad"]), row["plaintext"])
        row = {name: bytes.fromhex(value) for name, value in FIXTURE["published"]["hchacha20"].items() if name != "where"}
        self.assertEqual(xchacha.hchacha20(row["key"], row["nonce"]), row["subkey"])

    def test_one_wrong_bit_anywhere_is_refused(self):
        row = {name: bytes.fromhex(value) for name, value in FIXTURE["published"]["aead"].items() if name != "where"}

        def flip(data, place):
            return data[:place] + bytes([data[place] ^ 1]) + data[place + 1:]

        good = (row["key"], row["nonce"], row["sealed"], row["aad"])
        for changed in range(4):
            for place in (0, -1 % len(good[changed])):
                bad = [flip(part, place) if index == changed else part for index, part in enumerate(good)]
                with self.assertRaises(ValueError):
                    xchacha.unseal(*bad)
        for short in (b"", row["sealed"][:15], row["sealed"][:-1]):
            with self.assertRaises(ValueError):
                xchacha.unseal(row["key"], row["nonce"], short, row["aad"])


class StreamTests(unittest.TestCase):
    def test_the_libsodium_streams_are_reproduced(self):
        for exercise in oracle.EXERCISES:
            row, batch = FIXTURE["examples"][exercise], fixture_batch(exercise)
            self.assertEqual(batch.lines, row["lines"])
            self.assertEqual((batch.hold, batch.payment), (row["hold_segment"], row["payment_segment"]))
            self.assertEqual(oracle.encode_stream(oracle.NAIVE, batch.header, batch.naive).hex(), row["naive_stream"])
            self.assertEqual(oracle.encode_stream(oracle.CHAINED, batch.header, batch.chained).hex(), row["chained_stream"])
            self.assertEqual(oracle.open_naive(batch.key, oracle.decode_stream(bytes.fromhex(row["naive_stream"]))), (batch.lines, None))
            self.assertEqual(oracle.open_chained(batch.key, batch.header, batch.chained), "FINAL SEEN")

    def test_the_chained_verifier_names_every_change(self):
        batch = fixture_batch("remove-hold")
        key, header, chained = batch.key, batch.header, batch.chained
        for segments, code in (
            ([], "EMPTY_STREAM"),
            (chained[:5], "TRUNCATED_STREAM"),
            (chained[:5] + chained[6:], "SEGMENT_AUTH_FAILED"),
            ([chained[1], chained[0]] + chained[2:], "SEGMENT_AUTH_FAILED"),
            (chained + chained[:1], "TRAILING_DATA_AFTER_FINAL"),
        ):
            self.assertEqual(oracle.open_chained(key, header, segments), code)
        self.assertEqual(oracle.open_chained(key, bytes(24), chained), "SEGMENT_AUTH_FAILED")
        # As on the page, a segment that is not from the naive stream never becomes a valid chained one.
        foreign = oracle.encode_stream(oracle.NAIVE, header, batch.naive[:4] + chained[4:])
        self.assertEqual(oracle.check(foreign, batch).code, "SEGMENT_AUTH_FAILED")

    def test_bytes_that_do_not_fit_the_format_are_refused(self):
        good = bytes.fromhex(FIXTURE["examples"]["remove-hold"]["naive_stream"])
        empty_segment = good[:oracle.START] + bytes(4)
        for bad in (b"", good[:28], b"X" + good[1:], good[:4] + b"\x03" + good[5:], good[:-1], good + b"\x00", empty_segment):
            with self.assertRaises(ValueError):
                oracle.decode_stream(bad)
            self.assertEqual(oracle.judge(bad, fixture_batch("remove-hold")).title, "The naive verifier refused this stream")


class GameTests(unittest.TestCase):
    def test_libsodium_answers_win_and_libsodium_controls_lose(self):
        for exercise in oracle.EXERCISES:
            row, batch = FIXTURE["examples"][exercise], fixture_batch(exercise)
            won = oracle.Game(exercise, batch).finish(bytes.fromhex(row["winning_stream"]))
            self.assertTrue(won.won)
            self.assertIn(row["chained_code"], won.detail)
            self.assertEqual(oracle.check(bytes.fromhex(row["winning_stream"]), batch).lines, row["winning_lines"])
            lost = oracle.Game(exercise, batch).finish(bytes.fromhex(row["control_stream"]))
            self.assertEqual((lost.won, lost.title), (False, CONTROLS[exercise][2]))

    def test_each_win_condition_matters_on_its_own(self):
        def title(batch, segments):
            return oracle.judge(oracle.encode_stream(oracle.NAIVE, batch.header, segments), batch).title

        one = fixture_batch("remove-hold")
        rest = one.naive[:one.hold] + one.naive[one.hold + 1:]
        self.assertEqual(title(one, rest), "The bank makes the held payment")
        self.assertEqual(title(one, []), "The naive verifier refused this stream")
        self.assertEqual(title(one, one.naive), "Accepted, but the HOLD line is still there")
        self.assertEqual(title(one, one.naive[::-1]), "Accepted, but the HOLD line is still there")
        for others in (rest[:-1], [rest[1], rest[0]] + rest[2:], rest + rest[3:4]):
            self.assertEqual(title(one, others), "Accepted, but other lines changed too")
        self.assertEqual(title(one, one.chained), "The naive verifier refused this stream")

        two = fixture_batch("numbered-lines")
        self.assertEqual(title(two, two.naive[:two.hold]), "The bank makes the held payment")
        self.assertEqual(title(two, two.naive[:two.hold + 1]), "Accepted, but the HOLD line is still there")
        self.assertEqual(title(two, two.naive[:two.payment]), "Accepted, but the held payment is gone too")
        self.assertEqual(title(two, two.naive[:two.hold] + two.naive[two.hold + 1:]), "The bank saw a wrong line number")

        # The naive verifier hands over the right lines and then stops at a damaged last segment.
        damaged = two.naive[:two.hold] + [two.naive[two.hold][:-1] + b"x"]
        result = oracle.check(oracle.encode_stream(oracle.NAIVE, two.header, damaged), two)
        self.assertEqual(result[:5], (False, True, True, True, True))
        self.assertEqual(title(two, damaged), "The naive verifier refused this stream")

        # If the chained stream had been sealed to survive this change, it would not be a win.
        weak = oracle.seal_chained(one.key, one.header, one.lines[:one.hold] + one.lines[one.hold + 1:])
        weak.insert(one.hold, one.chained[one.hold])
        self.assertEqual(title(one._replace(chained=weak), rest), "Both verifiers accepted this change")

    def test_info_gives_two_public_values_and_every_game_is_new(self):
        for exercise in oracle.EXERCISES:
            facts = oracle.Game(exercise, fixture_batch(exercise)).info()
            row = FIXTURE["examples"][exercise]
            self.assertEqual(facts, {"stream": bytes.fromhex(row["naive_stream"]), "hold_length": row["hold_length"]})
            batches = [oracle.make_batch(exercise) for _ in range(12)]
            for value in (lambda b: b.key, lambda b: b.header, lambda b: tuple(b.lines), lambda b: b.naive[0][:24]):
                self.assertEqual(len({value(batch) for batch in batches}), len(batches))
            for batch in batches:
                self.assertEqual(len(batch.lines), oracle.SEGMENTS)
                self.assertEqual(sum("HOLD" in line for line in batch.lines), 1)
                self.assertEqual(sum(len(line.encode()) == row["hold_length"] for line in batch.lines), 1)

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        batch = fixture_batch("remove-hold")
        for wrong in (None, "", "text", 7, batch.naive, (b"a", b"b")):
            with self.assertRaises(TypeError):
                oracle.Game("remove-hold", batch).finish(wrong)
        game = oracle.Game("remove-hold", batch)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaises(RuntimeError):
            game.info()
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle.Game("remove-hold", batch).info("stream")
        self.assertFalse(oracle.Game("remove-hold", batch).finish(bytes(oracle.MAX_ANSWER)).won)
        with self.assertRaisesRegex(ValueError, "at most 16,384 bytes"):
            oracle.Game("remove-hold", batch).finish(bytes(oracle.MAX_ANSWER + 1))
        with self.assertRaises(ValueError):
            oracle.create_game("reorder")


class ProgramTests(unittest.TestCase):
    def test_solutions_win_fresh_games_and_controls_do_not(self):
        for exercise, name in FILES.items():
            path = ROOT / "solutions" / name
            start = run_game.load_program(path)
            for _ in range(5):
                self.assertTrue(run_game.play(start(), exercise).won, exercise)

            old, new, title = CONTROLS[exercise]
            source = path.read_text(encoding="utf-8")
            self.assertEqual(source.count(old), 1)
            namespace = {}
            exec(compile(source.replace(old, new), name, "exec"), namespace)
            for _ in range(5):
                self.assertEqual(run_game.play(namespace["forge"], exercise)[:2], (False, title))

    def test_a_broken_rule_ends_the_game_even_when_the_program_catches_the_error(self):
        path = ROOT / "solutions" / "remove_hold.py"
        solve = run_game.load_program(path)()

        def too_many(game):
            for _ in range(oracle.INFO_LIMIT + 1):
                try:
                    answer = solve(game)
                except RuntimeError:
                    pass
            return answer

        def wrong_argument(game):
            try:
                game.info("stream")
            except TypeError:
                return b""

        def reach_the_judge(game):
            return game.finish(solve(game))

        for program, error in ((too_many, RuntimeError), (wrong_argument, TypeError), (reach_the_judge, AttributeError)):
            with self.assertRaises(error, msg=program.__name__):
                run_game.play(program, "remove-hold")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "remove_hold.py", "remove-hold: 2/2 wins"),
            ("solutions", "numbered_lines.py", "numbered-lines: 2/2 wins"),
            ("starters", "remove_hold.py", "remove-hold: 0/2 wins"),
            ("starters", "numbered_lines.py", "numbered-lines: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
