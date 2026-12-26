# Snort 9×9 Search

A reproducible research snapshot of the V8 search for the 9×9 scoring Snort game.

## Result

For the target in this experiment, black must finish at least three points ahead. All 15 first-move classes under the square's D4 symmetries are `WHITE_CAN_DENY`.

- White can answer 76 of the 81 possible black first moves with the center `(5,5)`.
- Against a center opening, white can answer at `(3,5)` or any of its three symmetric images.
- Against an orthogonal neighbor of the center, white can answer at the corresponding orthogonal neighbor. The representative is black `(4,5)`, white `(5,4)`.
- The completed run searched `54,275,190,013,923` nodes.

This is a threshold result. It proves that black cannot force a margin of three. It does not determine whether the exact minimax value is 0, 1, or 2.

## Audit

The independent audit needs Python 3.

```powershell
python formal/verify_final.py
python formal/test_small_model.py
```

The checker validates the final checkpoint checksum, the SNORT8 header, all 15 completed root rows, the D4 cover of all 81 first cells, the legality of each logged white reply, and the final result line.

`formal/game_model.py` contains the small exact move relation. It is useful for checking the rules and for exhaustive experiments on small boards.

The audit verifies the published artifact and its result metadata. It is not a Lean or Coq proof of every search node. A stronger proof-producing search would emit a certificate for every losing black continuation, which a small trusted checker could validate using the exact game recurrence.

## Repository layout

- `src/v8` contains the pinned C++ solver.
- `formal/verify_final.py` checks the final artifact.
- `formal/game_model.py` defines the board and legal move relation.
- `data/final.search.state.0` is the completed checkpoint.
- `data/final.solver.log` contains the completed run log.
- `data/Results23.md` documents the `(3,4)` and `(2,3)` integration.
- `data/Coverage23.csv` records the cross-machine subgame coverage.
- `docs/FINAL_RESULT.md` summarizes the final result and its proof boundary.

The public tree excludes executable binaries, temporary checkpoints, profiling output, and machine-specific paths.

## License

This project is licensed under the [MIT License](LICENSE).
