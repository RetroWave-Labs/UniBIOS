"""Shared representation of physical records and edits to their decoded payloads."""

from dataclasses import dataclass, field
from typing import Any, Protocol


class BiosError(ValueError):
    """An input or edit cannot be interpreted safely."""


@dataclass(frozen=True)
class Module:
    key: str
    kind: int
    ident: int
    name: str
    offset: int
    end: int
    payload: bytes
    record: bytes
    flags: int = 0


@dataclass
class Item:
    kind: int
    ident: int
    name: str
    payload: bytes
    original: Module | None = None
    flags: int = 0
    options: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_module(cls, m: Module) -> "Item":
        return cls(m.kind, m.ident, m.name, m.payload, m, m.flags)


@dataclass
class Built:
    data: bytes
    allowed: list[tuple[int, int]]
    fixups: dict[str, bytes] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class Layout(Protocol):
    @property
    def family(self) -> str: ...

    @property
    def profile(self) -> str: ...

    @property
    def profile_verified(self) -> bool: ...

    @property
    def writable(self) -> bool: ...

    @property
    def modules(self) -> list[Module]: ...

    @property
    def details(self) -> dict: ...

    def module_role(self, module: Module) -> str | None: ...

    def build(self, items: list[Item]) -> Built: ...
