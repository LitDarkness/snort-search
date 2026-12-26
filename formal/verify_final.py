from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
sys.path.insert(0, str(ROOT / "formal"))
from game_model import initial, replay

N = 9
BOARD = set(range(N * N))

def checksum(body: bytes) -> int:
    value = 14695981039346656037
    for byte in body:
        value = ((value ^ byte) * 1099511628211) & ((1 << 64) - 1)
    return value

def transform(cell: int, d: int) -> int:
    row, col = divmod(cell, N)
    if d & 4:
        row, col = col, row
    if d & 1:
        row = N - 1 - row
    if d & 2:
        col = N - 1 - col
    return row * N + col

def orbit(cell: int) -> set[int]:
    return {transform(cell, d) for d in range(8)}

def read_snapshot(path: Path):
    raw = path.read_bytes()
    line, body = raw.split(b"\n", 1)
    assert int(line) == checksum(body), f"checksum failed for {path.name}"
    lines = body.decode("ascii").splitlines()
    header = lines.pop(0).split()
    assert header[1:6] == ["SNORT8", "5030293523991634026", "9", "3", "15"]
    rows = {}
    for _ in range(15):
        row = lines.pop(0).split()
        root, outcome, done = map(int, row[:3])
        assert len(row) == 8 and int(row[-1]) == 0
        rows[root] = row
    assert lines == ["END"]
    return header, rows

def read_log():
    results = {}
    pattern = re.compile(
        r"^root \((\d+),(\d+)\) WHITE_CAN_DENY(?: restored=1)? .*reply=\((\d+),(\d+)\)$"
    )
    for line in (DATA / "final.solver.log").read_text().splitlines():
        match = pattern.match(line)
        if match:
            r, c, wr, wc = map(int, match.groups())
            results[(r - 1) * N + c - 1] = (wr - 1) * N + wc - 1
    assert len(results) == 15, f"expected 15 root results, got {len(results)}"
    return results

def main():
    first = read_snapshot(DATA / "final.search.state.0")
    assert first[0][0] == "17902"
    roots = set(first[1])
    for root, row in first[1].items():
        assert row[1:3] == ["0", "1"], (root, row)
        assert row[6:] == ["-2", "0"]
    covered = set()
    for root in roots:
        cells = orbit(root)
        assert not covered & cells
        covered |= cells
    assert covered == BOARD
    replies = read_log()
    assert set(replies) == roots
    for root, reply in replies.items():
        state = replay((root,))
        assert reply in state.legal_moves(), (root, reply)
    assert "complete=1 result=WHITE_CAN_DENY" in (DATA / "final.solver.log").read_text()
    print("verified 15 completed roots, 81-cell D4 cover, legal replies, checksums and final result")

if __name__ == "__main__":
    main()

