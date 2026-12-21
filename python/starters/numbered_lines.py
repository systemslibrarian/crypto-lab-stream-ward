START = 29  # a stream starts with 29 bytes that belong to no segment
NONCE = 24  # every segment starts with its own nonce, a value used only once
TAG = 16  # every segment ends with its own tag, the value the verifier checks


def split_stream(stream: bytes) -> tuple[bytes, list[bytes]]:
    """Take a stream apart: its start, and the list of its segments."""
    start, rest, segments = stream[:START], stream[START:], []
    while rest:
        size = int.from_bytes(rest[:4], "big")  # 4 bytes give the size of the next segment
        segments.append(rest[4:4 + size])
        rest = rest[4 + size:]
    return start, segments


def join_stream(start: bytes, segments: list[bytes]) -> bytes:
    """Put a stream together: its start, then every segment with its size in front."""
    return start + b"".join(len(segment).to_bytes(4, "big") + segment for segment in segments)


def forge(oracle) -> bytes:
    info = oracle.info()
    start, segments = split_stream(info["stream"])

    # A segment is: nonce + encrypted line + tag. You cannot read the line.
    print("Before encryption, the HOLD line is", info["hold_length"], "bytes long.")
    for index, segment in enumerate(segments):
        print("Segment", index, "is", len(segment), "bytes long.")

    # TODO: change the list of segments so that the bank makes the held payment.
    # That payment stands directly before its HOLD line. The bank also checks
    # that the line numbers count 00, 01, 02 and so on.
    # For now this returns the stream unchanged, so the payment stays on hold.
    return join_stream(start, segments)
