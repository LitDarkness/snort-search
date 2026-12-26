# Snort 9x9

This repository contains the V8 search for the 9x9 scoring Snort experiment and the final 15-orbit result.

## Final result

For target black margin at least 3, all 15 D4 classes of the black first move are `WHITE_CAN_DENY`.

- 76 first cells can be answered by the center `(5,5)`.
- If black opens at the center, white can answer at `(3,5)` or any of its three D4 images.
- If black opens orthogonally next to the center, white can answer at `(5,4)` or the corresponding rotated or reflected cell.
- The final run searched `54,275,190,013,923` nodes.

This is a threshold result. It proves that black cannot force a margin of 3. It does not determine whether white wins or whether the exact game value is 0, 1, or 2.

## Reproduce the audit

PowerShell and Python 3 are enough for the independent metadata and board checks.

```powershell
python formal/verify_final.py
python formal/test_small_model.py
```

The checker validates the FNV-1a checksums, the SNORT8 header, all 15 completed root rows, the D4 orbit cover of all 81 first cells, and the legality of the logged white reply for each orbit representative.

The small model is an executable definition of the legal move relation. It is useful for checking the rules and for running exhaustive experiments on small boards.

## What the audit proves

The small checker proves that the published artifact is internally consistent and that the final solver log says the stated result for every symmetry class. The search itself is not a Lean or Coq proof. A full proof-producing version would emit a certificate for every losing black continuation, and a small trusted checker would verify every certificate node using the exact game recurrence.

## Files

- `src/v8` contains the pinned C++ solver.
- `formal/verify_final.py` checks the final artifact.
- `formal/game_model.py` defines the board and legal transition relation.
- `data/final.search.state.*` contains the two final checkpoint slots.
- `data/final.solver.log` contains the completed run log.
- `data/Results23.md` documents the `(3,4)` and `(2,3)` integration.
- `data/Coverage23.csv` records the cross-machine subgame coverage.

The binary files and intermediate benchmark directories are intentionally omitted from this public-ready tree.

## License

No license has been selected yet. Choose one before publishing if you want others to reuse the code.
