# Final result and useful structure

## The complete threshold result

The completed 9x9 run has 15 first-move classes under the dihedral symmetries of the square. Every class is `WHITE_CAN_DENY` for the target black margin of at least 3.

The result gives a compact first-move policy.

- For 76 first cells, white can answer at the center `(5,5)`.
- For the center first move, white can answer at `(3,5)`, with three rotated or reflected equivalents.
- For a first move orthogonally adjacent to the center, white can answer at the corresponding orthogonal neighbor. The representative is black `(4,5)`, white `(5,4)`.

The four cells adjacent to the center are exactly the cells that prevent white from using the center. That is the most striking geometric pattern in the completed data.

## What is proved

The solver proves a threshold statement.

```text
for every legal black first move,
there exists a legal white response,
and black cannot force a final margin of at least 3.
```

It does not prove the exact minimax value. The value may still be 0, 1, or 2.

## Search statistics

The final run searched 54,275,190,013,923 nodes. It recorded 22,547,543,336,112 transposition hits, with a reported hit ratio of 41.5 percent. The run completed all 15 root classes in 149 hours 3 minutes 26 seconds.

## Formal verification path

The repository contains a small trusted checker in `formal/verify_final.py`. It checks the artifact and the statement boundary.

1. It validates the FNV-1a checksum of the final checkpoint.
2. It validates the SNORT8 header and all 15 completed root rows.
3. It verifies that the 15 D4 orbits are disjoint and cover all 81 first cells.
4. It parses all 15 logged white replies.
5. It checks each reply with the independent move relation in `formal/game_model.py`.
6. It checks the final `complete=1 result=WHITE_CAN_DENY` line.

This is a reproducible result audit. It is not a fully formal proof of the search tree. The simple route to that stronger result is a proof-producing search. Each solved node would emit either a terminal certificate, a bound certificate, or a list of certificates for all legal children. A small checker would then validate the certificates without trusting the search order, transposition table, or pruning implementation.
