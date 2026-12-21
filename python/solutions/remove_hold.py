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

    # Encryption hides the text of a line, but not its length. Every segment is
    # 40 bytes longer than its line: 24 for the nonce and 16 for the tag.
    hold_size = NONCE + info["hold_length"] + TAG

    # Every segment has its own nonce and its own tag, so it is valid on its own.
    # Leave out the HOLD segment. The tags of all the others are still correct.
    kept = [segment for segment in segments if len(segment) != hold_size]
    return join_stream(start, kept)
