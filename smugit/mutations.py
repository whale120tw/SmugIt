"""Header / framing mutation dictionaries (level 2+).

Each mutation knows how to emit *raw header-line bytes* (so we control every
space, tab and odd byte), and carries a stable `key` used by the CVE registry
to attribute a desync to a known vulnerability.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

CRLF = b"\r\n"


# --------------------------------------------------------------------------- #
# Transfer-Encoding obfuscations
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class TEMutation:
    key: str
    label: str
    lines: tuple[bytes, ...]  # raw header lines (without trailing CRLF)


def _te(key: str, label: str, *lines: bytes) -> TEMutation:
    return TEMutation(key=key, label=label, lines=tuple(lines))


# The canonical set, drawn from the well-known PortSwigger / smuggler lists.
TE_MUTATIONS: list[TEMutation] = [
    _te("te.plain", "baseline chunked", b"Transfer-Encoding: chunked"),
    _te("te.nospace", "no space after colon", b"Transfer-Encoding:chunked"),
    _te("te.space_before_colon", "space before colon", b"Transfer-Encoding : chunked"),
    _te("te.tab_after_colon", "tab after colon", b"Transfer-Encoding:\tchunked"),
    _te("te.tab_value", "tab before value", b"Transfer-Encoding: \tchunked"),
    _te("te.vtab", "vertical tab in value", b"Transfer-Encoding:\x0bchunked"),
    _te("te.formfeed", "form feed in value", b"Transfer-Encoding:\x0cchunked"),
    _te("te.leading_space_name", "leading space in name", b" Transfer-Encoding: chunked"),
    _te("te.leading_tab_name", "leading tab in name", b"\tTransfer-Encoding: chunked"),
    _te("te.upper", "uppercase value", b"Transfer-Encoding: CHUNKED"),
    _te("te.cap", "capitalised value", b"Transfer-Encoding: Chunked"),
    _te("te.lower_name", "lowercase name", b"transfer-encoding: chunked"),
    _te("te.underscore", "underscore in name", b"Transfer_Encoding: chunked"),
    _te("te.quoted", "quoted value", b'Transfer-Encoding: "chunked"'),
    _te("te.xprefix", "x-prefixed value", b"Transfer-Encoding: xchunked"),
    _te("te.comma_identity", "chunked, identity", b"Transfer-Encoding: chunked, identity"),
    _te("te.identity_comma", "identity, chunked", b"Transfer-Encoding: identity, chunked"),
    _te("te.trailing_junk", "value with trailing junk", b"Transfer-Encoding: chunkedX"),
    _te("te.dup_valid_first", "duplicate TE (valid first)",
        b"Transfer-Encoding: chunked", b"Transfer-Encoding: x"),
    _te("te.dup_valid_last", "duplicate TE (valid last)",
        b"Transfer-Encoding: x", b"Transfer-Encoding: chunked"),
    _te("te.obs_fold", "obs-fold continuation",
        b"Transfer-Encoding:", b" chunked"),
    _te("te.lf_fold", "newline fold, no space",
        b"Transfer-Encoding:", b"chunked"),
    _te("te.null", "null byte before value", b"Transfer-Encoding: \x00chunked"),
    _te("te.cr_value", "bare CR in value", b"Transfer-Encoding: chunked\rx"),
]


# --------------------------------------------------------------------------- #
# Content-Length obfuscations
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CLMutation:
    key: str
    label: str
    render: Callable[[int], tuple[bytes, ...]]


CL_MUTATIONS: list[CLMutation] = [
    CLMutation("cl.plain", "baseline",
               lambda n: (f"Content-Length: {n}".encode(),)),
    CLMutation("cl.leading_zero", "leading zeros",
               lambda n: (f"Content-Length: 00{n}".encode(),)),
    CLMutation("cl.plus", "plus sign (int() quirk)",
               lambda n: (f"Content-Length: +{n}".encode(),)),
    CLMutation("cl.space_value", "whitespace padded value",
               lambda n: (f"Content-Length:  {n} ".encode(),)),
    CLMutation("cl.tab", "tab after colon",
               lambda n: (f"Content-Length:\t{n}".encode(),)),
    CLMutation("cl.lower", "lowercase name",
               lambda n: (f"content-length: {n}".encode(),)),
    CLMutation("cl.dup_same", "duplicate CL (same value)",
               lambda n: (f"Content-Length: {n}".encode(),
                          f"Content-Length: {n}".encode())),
    CLMutation("cl.dup_diff", "duplicate CL (different values)",
               lambda n: (f"Content-Length: {n}".encode(),
                          f"Content-Length: {n + 10}".encode())),
    CLMutation("cl.space_before_colon", "space before colon",
               lambda n: (f"Content-Length : {n}".encode(),)),
]


# --------------------------------------------------------------------------- #
# Chunk-size token obfuscations (body level)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ChunkMutation:
    key: str
    label: str
    render: Callable[[int], bytes]  # render the size token for a given size


CHUNK_MUTATIONS: list[ChunkMutation] = [
    ChunkMutation("chunk.plain", "lowercase hex", lambda n: f"{n:x}".encode()),
    ChunkMutation("chunk.upper", "uppercase hex", lambda n: f"{n:X}".encode()),
    ChunkMutation("chunk.leading_zero", "leading zeros", lambda n: f"00{n:x}".encode()),
    ChunkMutation("chunk.ext", "chunk extension", lambda n: f"{n:x};smug=1".encode()),
    ChunkMutation("chunk.trailing_space", "trailing space", lambda n: f"{n:x} ".encode()),
    ChunkMutation("chunk.leading_space", "leading space", lambda n: f" {n:x}".encode()),
]


# --------------------------------------------------------------------------- #
# Line-ending transforms (applied to the header section of a raw request)
# --------------------------------------------------------------------------- #
def split_head_body(raw: bytes) -> tuple[bytes, bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    return head, (sep + body if sep else body)


def le_bare_lf(raw: bytes) -> bytes:
    """Replace CRLF with bare LF in the header section only."""
    head, body = split_head_body(raw)
    return head.replace(b"\r\n", b"\n") + body


def le_bare_cr(raw: bytes) -> bytes:
    head, body = split_head_body(raw)
    return head.replace(b"\r\n", b"\r") + body


def le_lfcr(raw: bytes) -> bytes:
    head, body = split_head_body(raw)
    return head.replace(b"\r\n", b"\n\r") + body


@dataclass(frozen=True)
class LineEndingMutation:
    key: str
    label: str
    transform: Callable[[bytes], bytes]


LINE_ENDING_MUTATIONS: list[LineEndingMutation] = [
    LineEndingMutation("le.crlf", "standard CRLF", lambda r: r),
    LineEndingMutation("le.bare_lf", "bare LF line endings", le_bare_lf),
    LineEndingMutation("le.bare_cr", "bare CR line endings", le_bare_cr),
    LineEndingMutation("le.lfcr", "LF-CR line endings", le_lfcr),
]
