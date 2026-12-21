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

    # Find the HOLD segment by its size, as in the first exercise.
    hold_size = NONCE + info["hold_length"] + TAG
    hold = [len(segment) for segment in segments].index(hold_size)

    # If only the HOLD segment were missing, the line numbers would have a gap.
    # So keep the segments in front of it and leave out all the others. Their
    # numbers still count 00, 01, 02 and so on, and nothing tells the bank that
    # the end is missing.
    return join_stream(start, segments[:hold])
