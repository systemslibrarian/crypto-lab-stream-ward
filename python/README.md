# Stream Ward Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-stream-ward/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/remove_hold.py` and read it. It already takes a stream apart into segments and
   puts segments together again.
2. Run it. It returns the stream unchanged, so it wins no games yet.

   ```sh
   python3 run_game.py starters/remove_hold.py
   ```

3. Change the program until it wins. Then do the same with `starters/numbered_lines.py`.

On Windows, type `py` instead of `python3`.

## The game

A batch is a list of payments for a bank. It has 13 lines, and every line is sealed as one segment
with the naive split. One line is a HOLD line. It tells the bank not to pay one account. The bank
reads the whole batch before it pays.

Your program calls `oracle.info()` and receives a dictionary:

- `"stream"`: the sealed stream, as bytes;
- `"hold_length"`: the length of the HOLD line in bytes, before encryption.

It returns the whole changed stream as bytes. You win when all of this is true:

- the naive verifier accepts your stream;
- the bank receives the held payment, but no HOLD line;
- the other lines follow the rule of the exercise;
- the chained verifier refuses the same change.

| File | Rule for the other lines |
| --- | --- |
| `remove_hold.py` | The other 12 lines must all arrive, once each and in the same order. |
| `numbered_lines.py` | Every line starts with its number. The numbers must count 00, 01, 02 and so on. |

In `remove_hold.py` the HOLD line stands directly before its payment, and an END line closes the
batch. In `numbered_lines.py` the HOLD line stands directly after its payment, and there is no END
line. Every game makes a new key and a new batch. You may call `oracle.info()` up to 8 times per
game. A program that breaks a rule, for example with a ninth call, stops the run with an error. It
is never counted as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the batch, the two verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the cipher XChaCha20-Poly1305 and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The code here is a small teaching program. To encrypt real files, use a maintained library, for
example the `crypto_secretstream` functions of libsodium.
