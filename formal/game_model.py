"""Small, exact semantic model for scoring Snort move legality.

This module intentionally contains no search heuristic. A position consists of
black stones, white stones, and the side to move. A move is legal when the
chosen cell is empty and is not in the closed neighbourhood of an opposing
stone. The transition is deterministic and can be exhaustively explored on
small boards.
"""
from dataclasses import dataclass
from functools import lru_cache

@dataclass(frozen=True)
class Position:
    n: int
    black: frozenset[int]
    white: frozenset[int]
    turn: int  # 0 black, 1 white

    @property
    def cells(self):
        return frozenset(range(self.n * self.n))

    def neighbourhood(self, cell: int) -> frozenset[int]:
        r, c = divmod(cell, self.n)
        return frozenset(
            x * self.n + y
            for x in range(max(0, r - 1), min(self.n, r + 2))
            for y in range(max(0, c - 1), min(self.n, c + 2))
            if abs(x - r) + abs(y - c) <= 1
        )

    def legal_moves(self) -> frozenset[int]:
        own = self.black if self.turn == 0 else self.white
        enemy = self.white if self.turn == 0 else self.black
        empty = self.cells - own - enemy
        blocked = frozenset(
            cell for cell in empty
            if self.neighbourhood(cell) & enemy
        )
        return empty - blocked

    def play(self, cell: int) -> "Position":
        if cell not in self.legal_moves():
            raise ValueError(f"illegal move {cell}")
        if self.turn == 0:
            return Position(self.n, self.black | {cell}, self.white, 1)
        return Position(self.n, self.black, self.white | {cell}, 0)


def initial(n: int = 9) -> Position:
    return Position(n, frozenset(), frozenset(), 0)


def replay(moves: tuple[int, ...], n: int = 9) -> Position:
    state = initial(n)
    for move in moves:
        state = state.play(move)
    return state


@lru_cache(None)
def terminal_sequences(state: Position) -> int:
    """Count legal continuation sequences on small boards.

    This is a rule test, not the 9x9 minimax proof. It gives a compact way to
    check that the transition relation is executable and deterministic.
    """
    moves = state.legal_moves()
    if not moves:
        return 1
    return sum(terminal_sequences(state.play(move)) for move in moves)
