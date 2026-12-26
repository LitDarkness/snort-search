// g++ -std=c++20 -O2 -pthread test_solver.cpp -o test_solver && ./test_solver
#define SNORT_TEST
#include "snort_solver.cpp"
#include <random>

// Small independent minimax on a list of remaining cells. No symmetry,
// safe-move compression, dominance, bounds, or transposition tables.
static int brute(const std::vector<int> &cells, int a, int b, int t) {
    if (!a || !b) return std::popcount(unsigned(a)) - std::popcount(unsigned(b));
    int best = t ? 999 : -999;
    for (int i = 0; i < int(cells.size()); ++i) {
        if (!((t ? b : a) & (1<<i))) continue;
        int closed = 0;
        for (int j = 0; j < int(cells.size()); ++j) {
            int dist = std::abs(cells[i]/N - cells[j]/N) + std::abs(cells[i]%N - cells[j]%N);
            if (dist <= 1) closed |= 1<<j;
        }
        if (t) best = std::min(best, -1 + brute(cells, a & ~closed, b ^ (1<<i), 0));
        else best = std::max(best, 1 + brute(cells, a ^ (1<<i), b & ~closed, 1));
    }
    return best;
}

int main() {
    std::mt19937 rng(17);
    int cases = 0;
    for (int n : {1,3,5,7,9,11}) {
        init_board(n);
        for (int i = 0; i < n*n; ++i) {
            assert(ctz(bit(i)) == i);
            for (int j = 0; j < n*n; ++j) {
                int d = std::abs(i/n-j/n) + std::abs(i%n-j%n);
                assert(bool(NH[i] & bit(j)) == (d <= 1));
            }
            auto v = images(bit(i));
            for (int k=0; k<8; ++k) {
                int r = (k&4) ? i%n : i/n, c = (k&4) ? i/n : i%n;
                if (k&1) c=n-1-c;
                if (k&2) r=n-1-r;
                assert(v[k] == bit(r*n+c));
            }
        }
        for (int target : {-3,0,1,3,5}) {
            TARGET = target;
            Solver s(10);
            for (int sample = 0; sample < 100; ++sample) {
                std::vector<int> cells;
                int base = rng() % (n*n);
                int count = std::min(n*n, 8);
                while (int(cells.size()) < count) {
                    int i = rng() % (n*n);
                    if (sample % 2 && std::abs(i/n-base/n)+std::abs(i%n-base%n)>3) continue;
                    if (std::find(cells.begin(),cells.end(),i)==cells.end()) cells.push_back(i);
                }
                int a=0,b=0;
                Bits A=0,B=0;
                for (int j = 0; j < count; ++j) {
                    int side = 1 + rng()%3;
                    if (side&1) { a |= 1<<j; A |= bit(cells[j]); }
                    if (side&2) { b |= 1<<j; B |= bit(cells[j]); }
                }
                for (int turn : {0,1}) {
                    bool want = turn + brute(cells,a,b,turn) >= TARGET;
                    assert(s.dfs(A,B,0,0,turn) == want);
                    auto x = images(A), y = images(B);
                    for (int k=0;k<8;++k) assert(s.dfs(x[k],y[k],0,0,turn)==want);
                    ++cases;
                }
            }
        }
    }
    std::cout << cases << " positions and all D4 transforms passed\n";
}
