# Stream Ward

**Streaming AEAD · XChaCha20-Poly1305 · secretstream-style chaining**

A browser demo of a one-shot buffer API's memory ceiling — and why splitting a file
into chunks, on its own, does not protect ordering or completeness.

**Live demo:** https://systemslibrarian.github.io/crypto-lab-stream-ward/

---

## What It Is

One-shot authenticated encryption puts a single Poly1305 tag over an entire message. That
tag cannot be checked until the last byte has been read, so trusted plaintext release must
wait for whole-message authentication. **In the one-shot buffer API model shown here**, the
whole ciphertext stays in RAM while a separate plaintext output buffer is allocated. Its
modeled peak is roughly **two times the file size**; this is an API/storage assumption,
not an inherent memory requirement of one authentication tag.

Staged disk storage or an authenticate-then-decrypt reread of the same immutable ciphertext
can bound RAM while retaining whole-message authentication, with different I/O and latency.
Any staged plaintext remains untrusted until the tag verifies; a reread must not allow the
authenticated ciphertext to change between passes. These alternatives are not implemented
or measured by this allocation model.

The fix everyone reaches for is to cut the file into segments and authenticate each one.
That bounds this model's per-segment buffers and introduces a new one: each segment is now a
valid standalone message, so an attacker who cannot read or forge a single byte can still
**reorder, delete, or truncate** the segment list, and every surviving tag still verifies.
The application is handed a file the sender never wrote, with no error raised.

This demo builds both sides:

- **Stream Ward**, a hand-rolled secretstream-style chained construction. Real
  **XChaCha20-Poly1305** (`@noble/ciphers`) per segment, with each tag covering a rolling
  **SHA-256** chain state (`@noble/hashes`) plus the segment's sequence number, and an
  authenticated **FINAL** flag inside the encrypted block.
- **Naive split**, the deliberately-broken control. Same cipher, unique nonces per chunk,
  no chaining. It is never the default and is marked broken wherever it appears.

In the [Challenge](#challenge-remove-a-line-in-python), students attack the naive split with their
own Python program and measure how often the attack works. Both verifiers judge every answer.

**Security model.** The attacker sees the ciphertext and can delete or rearrange whole
frames. They do not have the key and never modify bytes inside a frame — if rearranging
intact, individually-valid ciphertexts is enough to change what the application reads, the
construction is broken.

**Not production crypto.** This is a teaching demo. For real work use libsodium's
`crypto_secretstream_xchacha20poly1305`, the [age](https://age-encryption.org/) format, or
Tink's streaming AEAD.

### The construction

```
DOMAIN = "crypto-lab/stream-ward/v1"

chain[0]   = SHA-256( DOMAIN ‖ "chain-init" ‖ header )
nonce[i]   = SHA-256( DOMAIN ‖ "nonce" ‖ chain[i] ‖ LE64(i) )[0..24]
aad[i]     = DOMAIN ‖ "seg" ‖ LE64(i) ‖ chain[i]
inner[i]   = flag[i] ‖ plaintext[i]      flag = 0x01 on the last segment, else 0x00
ct[i]      = XChaCha20-Poly1305( key, nonce[i], aad[i] ).encrypt( inner[i] )
chain[i+1] = SHA-256( DOMAIN ‖ "chain" ‖ chain[i] ‖ LE64(i) ‖ ct[i] )
```

`chain[i]` absorbs every earlier ciphertext *including its Poly1305 tag*, so a segment that
moves lands on a chain state its tag does not cover. `LE64(i)` in the associated data binds
each segment to its position. The FINAL flag lives inside the encrypted block, so a
truncated stream ends on a segment that authenticates as MESSAGE — and the verifier can say
exactly that.

`chain[i]` is **not secret**: it is derived from the public header and the ciphertexts, and
an attacker can compute it too. Confidentiality comes from the key alone; the chain buys
ordering and completeness, nothing more.

---

## Exhibits

1. **The RAM ceiling** (modelled). A file-size slider from 1 MiB to 10 GiB, a segment-size
   selector and a RAM limit. Two panels on one shared y-scale: one-shot climbs linearly as
   it buffers the ciphertext, jumps again when the plaintext buffer is allocated, and slams
   into a red OOM ceiling; chunked oscillates inside a two-segment band regardless of file
   size, with a magnified inset showing the sawtooth. Memory footprint is modelled from
   tracked buffer allocations, not measured process RSS — the exhibit says so in its own
   chrome.
2. **The chain** (real crypto). The sealed segments of a settlement batch, each row showing
   its real chain state, derived nonce and ciphertext length, stitched together by the
   actual `chain[i+1] = SHA-256(chain[i] ‖ i ‖ ct[i])` step. A construction switch flips the
   whole exhibit to the naive split, where the rows visibly float apart with nothing binding
   them.
3. **Break it yourself** (real crypto). Truncate, Reorder and Drop, applied to the frames
   without touching a byte inside any of them, then run through the genuine verifier. Under
   Stream Ward each aborts with a specific code (`TRUNCATED_STREAM`, `SEGMENT_AUTH_FAILED`);
   under the naive split each is accepted silently and the corrupted ledger it produces is
   shown, with the moved and missing lines called out.
4. **Scorecard.** A 3 × 2 grid — three attacks against both constructions — that fills in
   with what the verifier actually reported for each combination you ran. Nothing in it is
   pre-written.
5. **Challenge** (real crypto). Two exercises in which a student's own Python program changes a
   sealed batch of payments. Each run plays 10 to 20 fresh games and shows the success rate.

---

## Challenge: Remove a Line in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-stream-ward/#challenge) lets
students write and run Python in the page. It has two exercises, both at beginner level. A batch
has 13 lines, and every line is sealed as one segment. One line is a HOLD line. It tells the bank
not to pay one account.

| Exercise | What is special about the batch | What the other lines must do |
| --- | --- | --- |
| Remove the HOLD line | an END line closes the batch | all 12 arrive, once each and in the same order |
| Get past numbered lines | every line starts with its own number, inside the encryption, and there is no END line | their numbers count 00, 01, 02 and so on |

The program receives the stream sealed with the naive split and the length of the HOLD line in
bytes. It returns the whole changed stream. Every game makes a new key, header, nonces, accounts
and amounts, and a new place for the HOLD line. A game is won only when all of these are true:

1. The naive verifier accepts the returned stream.
2. The bank receives no HOLD line.
3. The other lines follow the rule of the exercise.
4. The bank receives the payment that the HOLD line stops.
5. The chained verifier refuses the same change. For this check, the game seals the same batch
   with the chained construction and changes that stream in the same way.

The two worked solutions should win every game. The starters return the stream unchanged and
should win none. Two failed attempts should win none either: overwriting the HOLD segment with
zero bytes, and taking only the HOLD segment out of the numbered batch. A guess that does not look
at the sizes of the segments wins at most 1 game in 10, because the HOLD line can stand in 10
places. An exception, a wrong return type or a timeout stops the run as an error and is never
counted as a win.

The bank in this game reads the whole batch before it pays. This is different from Exhibit 3, so
moving the HOLD line behind its payment is accepted by the naive verifier but does not win.

The verifiers are the ones that the exhibits use, in `src/stream/`. The rules of the game are in
`src/challenge/held-payment.ts`. Python runs in the browser with Pyodide, which is served from
this site and is loaded only when the first run starts.

**Python kit.** The panel links to `stream-ward-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

---

## When to Use It

**Use a chained / streaming AEAD when:**

- The plaintext can be larger than the memory you are willing to spend on it — backups,
  video, object storage, log shipping, database dumps.
- The consumer processes data incrementally and must not act on out-of-order or partial
  content.
- You need the receiver to be able to distinguish "the file ended" from "the file stopped".

**Do NOT use this pattern when:**

- **You need random access.** Chaining is strictly sequential by design; seeking to segment
  9,000 means processing everything before it. Seekable encrypted formats use a different
  structure (per-segment independent nonces plus a separately authenticated index, or a
  Merkle tree over segments).
- **The message is small.** A single AEAD call is simpler, smaller on the wire, and has no
  ordering surface at all. Do not add a stream format to protect a 4 KB blob.
- **You were about to hand-roll it.** Use the demo to understand the shape, then use
  libsodium, age, or Tink.

---

## Live Demo

https://systemslibrarian.github.io/crypto-lab-stream-ward/

At the live site you can drag the file size to 10 GiB and watch one-shot die against a 2 GiB
ceiling while the chunked meter holds at 128 KiB; switch between the chained and naive
constructions; fire all three attacks under each; and watch the scorecard fill in with the
verifier's own answers. Everything below Exhibit 1 is real cryptography running in your
browser. The key is generated per page load, held in memory only, and never stored or
transmitted. The Challenge makes a new key for every game. There is no backend.

---

## What Can Go Wrong

- **Chunking without chaining.** The headline failure. Individually authenticated chunks
  give you no ordering and no completeness guarantee; Exhibit 3 shows all three attacks
  succeeding silently against it.
- **Forgetting the end-of-stream marker.** Without an authenticated FINAL flag, a truncated
  stream is indistinguishable from a complete one. This is the single most commonly omitted
  piece of a home-made chunked format.
- **Acting on the prefix.** Even a correct streaming verifier releases each segment as it is
  authenticated, so a truncation attack still gets your application to process the prefix
  before the abort fires. Detection is not undo — check for FINAL before you treat a stream
  as a complete file. The demo makes this point explicitly rather than pretending the
  rejection was free.
- **Nonce reuse across segments.** Deriving each nonce from a per-stream random header keeps
  them unique; a counter reused under a fixed key across two streams would be catastrophic.
  The demo tests that no nonce repeats within a stream and that two headers give disjoint
  nonce sets.
- **Lenient parsing.** A frame length that runs past the end of the buffer, a zero-length
  frame, or a dangling length prefix are all hard rejects here. A lenient parser hands the
  verifier a stream the sender never wrote — the same class of bug the demo is about.
- **Assuming big chunks are free.** Segment size is a direct memory/overhead trade: 1 MiB
  segments cost 64× the memory of 16 KiB segments and save you tag bytes. Exhibit 1 lets you
  move it and watch both sides.

---

## Real-World Usage

- **libsodium** — `crypto_secretstream_xchacha20poly1305_*`, the construction this demo is
  modelled on. Its implementation automatically rekeys before its internal counter can repeat under the old key. Stream Ward keeps its session key for the illustrative stream.
- **age** — the file encryption tool; its payload is ChaCha20-Poly1305 in 64 KiB chunks with
  a final-chunk marker.
- **Tink** — `StreamingAead` (AES-GCM-HKDF-Streaming, AES-CTR-HMAC-Streaming).
- **TLS 1.3 records** — the same idea at a different scale: a per-record AEAD with a sequence
  number folded into the nonce, plus `close_notify` as the end-of-stream signal.
- **Signal, MLS, and backup formats** generally — anywhere a message stream must resist
  reordering and truncation, not just forgery.

---

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-stream-ward.git
cd crypto-lab-stream-ward
npm install
npm run dev          # http://localhost:5173/crypto-lab-stream-ward/

npm test             # 96 unit tests, including 8 spec KATs, and 12 Python kit tests
npm run build        # typecheck + production build
npm run test:a11y    # WCAG 2.1 AA gate against the production build, both themes
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

The a11y gate needs the Playwright browser once: `npx playwright install --with-deps chromium`.

---

## Build & Verify

**96 unit tests (Vitest), 8 of them spec KATs and 12 for the Challenge**, run in CI before anything is built:

| KAT | Source |
| --- | --- |
| AEAD_XCHACHA20_POLY1305 encrypt / decrypt / AAD rejection | `draft-irtf-cfrg-xchacha-03` §A.1, §A.3.1 |
| ChaCha20 encryption at block counter 1 | RFC 8439 §2.4.2 |
| Poly1305 one-time authenticator | RFC 8439 §2.5.2 |
| SHA-256 (`"abc"`, two-block) | NIST, "Examples with Intermediate Values": SHA-256 |
| SHA-256 (empty) | NIST CAVP `SHA256ShortMsg.rsp`, Len = 0 |

KAT file: [`src/stream/kat.test.ts`](src/stream/kat.test.ts). The rest cover round-trips,
nonce and chain hygiene, strict wire parsing, and the attack surface:

- Every swap of any two frames, every single-frame drop, and every truncation length is
  rejected by the chained verifier — not just the three the UI's buttons fire.
- A passing test proves the **vulnerable** path is vulnerable:
  [`src/stream/naive.test.ts`](src/stream/naive.test.ts) asserts that truncate, reorder, drop
  and replay are all *accepted* by the naive split, and that it still catches a flipped bit —
  so the demo's claim is that chunk binding is missing, not that the cipher is broken.
- The memory model is tested as a model: the allocation ledger's invariants, one-shot's 2×
  peak, chunked's flat peak across a 10,000× range of file sizes, and both OOM paths.

**Challenge tests.**

- **12 tests for the Python kit**, which has its own separate Python version of both verifiers.
  They include the published examples in `draft-irtf-cfrg-xchacha-03` §2.2.1 and §A.3.1.
- **12 browser tests** in `e2e/challenge.spec.ts`. They run real Python in the page, and they check
  the finished panel for accessibility problems at three screen widths.
- **52 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes
  the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/held-payment.json` holds two sealed batches that the page and the kit must both
judge in the same way. They were made with libsodium and Python's `hashlib`, not with this lab's
code.

**Accessibility gate.** `npm run test:a11y` runs `@axe-core/playwright` against the
production build in **both** themes, driving the page through every result state first —
the OOM run, both constructions, all three attacks under each, and the filled scorecard —
because an unscanned state is an ungated state. Zero WCAG 2.1 A/AA violations, and the
GitHub Pages deploy is blocked if that ever stops being true. The gate also scans the Challenge
after a finished run and after an error, in the dark theme that the page uses.

**Deploy.** GitHub Actions (`.github/workflows/deploy.yml`): `npm ci` → unit tests → build
(the typecheck rides inside it) → Playwright browser → a11y gate → Pages. Vite `base` is
`/crypto-lab-stream-ward/` and there are no root-absolute asset paths, so the site works
under the project subpath.

---

## Performance

In the exhibits, all cryptography runs in the browser on a six-segment, ~250-byte message, so
sealing and verifying are instantaneous — this demo is not a benchmark, and no timing claim is made.
The memory exhibit does walk its allocation ledger for real: at 10 GiB with 64 KiB segments
that is 163,840 loop iterations and 327,681 tracked allocations, completing in a few
milliseconds. The animation length is a fixed 3.4 seconds chosen for legibility and measures
nothing.

---

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Poly1305 paper.** Daniel J. Bernstein. The Poly1305-AES Message-Authentication Code. Fast Software Encryption (FSE 2005), pp. 32–49, 2005. [doi:10.1007/11502760_3](https://doi.org/10.1007/11502760_3). Defines the Poly1305 authenticator, there combined with AES, behind every tag in this lab: the one tag over the whole file that Exhibit 1's one-shot decrypt must wait for, and the 16-byte tag on each segment.
- **ChaCha20-Poly1305 comparison.** Y. Nir, A. Langley. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439, 2018. [doi:10.17487/RFC8439](https://doi.org/10.17487/RFC8439). The IETF primitive profile referenced in the streaming-encryption comparison.
- **Online authenticated encryption.** Viet Tung Hoang, Reza Reyhanitabar, Phillip Rogaway, Damian Vizár. Online Authenticated-Encryption and its Nonce-Reuse Misuse-Resistance. Advances in Cryptology – CRYPTO 2015, pp. 493–517, 2015. [doi:10.1007/978-3-662-47989-6_24](https://doi.org/10.1007/978-3-662-47989-6_24). Sets out nonce-based online authenticated encryption, in which a long message is encrypted and checked in pieces as it streams, the setting of Stream Ward; the Tink paper below analyses a deployed streaming format in an extended version of this framework.
- **Replays, reordering and drops.** Colin Boyd, Britta Hale, Stig Frode Mjølsnes, Douglas Stebila. From Stateless to Stateful: Generic Authentication and Authenticated Encryption Constructions with Application to TLS. Topics in Cryptology – CT-RSA 2016, pp. 55–71, 2016. [doi:10.1007/978-3-319-29485-8_4](https://doi.org/10.1007/978-3-319-29485-8_4). Ranks authenticated encryption from protection against forgeries alone up to protection against forgeries, replays, reordering and drops, and shows how sequence numbers lift a scheme up those levels: the naive split stops forgeries only, which is why Reorder and Drop in Exhibit 3 and the first Challenge exercise get through it.
- **Termination of a secure channel.** Colin Boyd, Britta Hale. Secure Channels and Termination: The Last Word on TLS. Progress in Cryptology – LATINCRYPT 2017, pp. 44–65, 2019. [doi:10.1007/978-3-030-25283-0_3](https://doi.org/10.1007/978-3-030-25283-0_3). Takes up termination, how a secure channel ends, with TLS as the example: numbered lines cannot show that a stream was cut short, as the second Challenge exercise shows, and Stream Ward's authenticated FINAL flag covers that case.
- **Prefix truncation attack on SSH.** Fabian Bäumer, Marcus Brinkmann, Jörg Schwenk. Terrapin Attack: Breaking SSH Channel Integrity By Sequence Number Manipulation. arXiv:2312.12422, 2023; published at the 33rd USENIX Security Symposium, 2024. [doi:10.48550/arxiv.2312.12422](https://doi.org/10.48550/arxiv.2312.12422). Deletes encrypted packets at the start of an SSH connection without the client or server noticing, because some optional handshake messages are not authenticated and SSH does not reset its sequence numbers when encryption keys take effect: a deployed protocol in which, as with Drop in Exhibit 3, nothing is forged and packets simply go missing.
- **Security of Tink's streaming encryption.** Viet Tung Hoang, Yaobin Shen. Security of Streaming Encryption in Google's Tink Library. Proceedings of the 2020 ACM SIGSAC Conference on Computer and Communications Security (CCS 2020), pp. 243–262, 2020. [doi:10.1145/3372297.3417273](https://doi.org/10.1145/3372297.3417273). Analyses the multi-user security of the streaming encryption in Tink, one of the libraries this lab recommends over a hand-rolled format, shows that its random nonces and nonce-based key derivation improve the bound, and gives two alternatives that are more robust when randomness fails.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [Poly1305 MAC](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [HPKE Envelope](https://systemslibrarian.github.io/crypto-lab-hpke-envelope/)
- [Ratchet Wire](https://systemslibrarian.github.io/crypto-lab-ratchet-wire/)
- [Sector Vault](https://systemslibrarian.github.io/crypto-lab-sector-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
