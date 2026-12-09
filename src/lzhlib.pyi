"""Interface provided by the lhafile 0.3.1 native extension."""

from io import BytesIO
from types import SimpleNamespace

class LZHDecodeSession:
    def __init__(self, source: BytesIO, output: BytesIO, info: SimpleNamespace, /) -> None: ...
    @property
    def output_pos(self) -> int: ...
    def do_next(self) -> bool: ...
