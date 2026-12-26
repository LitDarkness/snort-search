CXX ?= g++
CXXFLAGS ?= -O3 -march=native -std=c++20 -pthread
FAST = -DSNORT_FAST -DSNORT_SPLIT
HEADERS = experimental/pieces.hpp experimental/cuts.hpp experimental/template.inc experimental/fast.hpp experimental/split.hpp experimental/reuse.hpp experimental/front.hpp experimental/help.hpp checkpoint/cursor.hpp checkpoint/snapshot.hpp
.PHONY: check
solver: snort_solver.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $(FAST) -DSNORT_RESUME $< -o $@
verify: verify.cpp snort_solver.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@
test_solver: test_solver.cpp snort_solver.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) -DSNORT_FAST $< -o $@
test_ring: test_ring.cpp snort_solver.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@
test_help: test_help.cpp snort_solver.cpp $(HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@
check: solver verify test_solver test_ring test_help
	./test_help
	./test_ring
	./test_solver
	./verify
	./verify force-split
	python3 check_template.py
	cd ../theory && python3 audit.py
	python3 checkpoint/test_recovery.py ./solver
	python3 checkpoint/test_import.py ./solver ../sample.state ../held.state ../latest.state ../live4.state ../pinned44.state ../pinned45.state
