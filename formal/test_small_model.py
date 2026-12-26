from game_model import initial, replay, terminal_sequences

assert replay((0,), 3).black == frozenset({0})
assert 8 in replay((0,), 3).legal_moves()
assert 1 not in replay((0,), 3).legal_moves()
assert terminal_sequences(initial(1)) == 1
print("small exact move model passed")

