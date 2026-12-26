// Exact solver for scoring Snort / 封域棋, up to 11 x 11.
// BLACK starts. Play on an empty cell with no orthogonal enemy neighbour.
// Pass only if unable to move. When neither side can move, score = B-W.
// Decide whether BLACK can guarantee score >= target.
// g++ -O3 -march=native -std=c++20 -pthread snort_solver.cpp -o snort_solver
// Optional faster search: add -DSNORT_FAST (requires experimental/fast.hpp).
// Add -DSNORT_SPLIT together with -DSNORT_FAST for third-ply work sharing.
// With both flags add -DSNORT_RESUME for durable per-directory checkpoints.
// ./snort_solver [n=7] [target=3] [threads=8] [tt_log2=23]
// Each worker owns 32 * 2^tt_log2 bytes. SNORT_PROGRESS names a status file.

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using U = std::uint64_t;
using Bits = __uint128_t;
using Clock = std::chrono::steady_clock;
constexpr int MAX_CELLS = 121;
[[maybe_unused]] constexpr Bits RESULT = Bits{1} << 127;
static Bits BOARD, LEFT, RIGHT, NH[MAX_CELLS];
static int N, TARGET, RANK[MAX_CELLS];
static std::atomic<bool> stop{false};

static inline Bits bit(int i) { return Bits{1} << i; }
static inline int pc(Bits x) { return std::popcount(U(x)) + std::popcount(U(x >> 64)); }
static inline int ctz(Bits x) {
    return U(x) ? std::countr_zero(U(x)) : 64 + std::countr_zero(U(x >> 64));
}

// Dense row-major indexing leaves seven spare bits per word even at 11x11.
static inline Bits hood(Bits x) {
    return (x | ((x & ~LEFT) >> 1) | ((x & ~RIGHT) << 1)
              | (x >> N) | (x << N)) & BOARD;
}

using Images = std::array<Bits, 8>;
alignas(64) static Images maps[16][256];
static void init_board(int n) {
    N = n;
    BOARD = bit(N*N) - 1;
    LEFT = RIGHT = 0;
    for (int r = 0; r < N; ++r) {
        LEFT |= bit(r*N);
        RIGHT |= bit(r*N+N-1);
    }
    for (auto &row : maps) for (auto &v : row) v.fill(0);
    for (int i = 0; i < N*N; ++i) {
        int r = i/N, c = i%N;
        RANK[i] = std::abs(2*r-(N-1)) + std::abs(2*c-(N-1));
        NH[i] = hood(bit(i));
        assert(pc(NH[i]) == 1 + (r>0) + (c>0) + (r+1<N) + (c+1<N));
        for (int k = 0; k < 8; ++k) {
            int rr = r, cc = c;
            if (k & 4) std::swap(rr, cc);
            if (k & 1) cc = N-1-cc;
            if (k & 2) rr = N-1-rr;
            maps[i/8][1 << (i%8)][k] = bit(rr*N+cc);
        }
    }
    // Tabulate all eight symmetry images of each byte, including the last
    // partial byte. Only board bits enter the transforms, never metadata.
    for (auto &row : maps) for (int j = 1; j < 256; ++j)
        for (int k = 0; k < 8; ++k)
            row[j][k] = row[j & -j][k] | row[j & (j-1)][k];
}

static inline Images images(Bits x) {
    Images v{};
    for (int j = 0; x; ++j, x >>= 8) {
        const auto &part = maps[j][U(x) & 255];
        for (int k = 0; k < 8; ++k) v[k] |= part[k];
    }
    return v;
}

static inline void canon(Bits &a, Bits &b) {
    const auto x = images(a);
    const auto y = images(b);
    int best = 0;
    for (int k = 1; k < 8; ++k)
        if (x[k] < x[best] || (x[k] == x[best] && y[k] < y[best])) best = k;
    a = x[best];
    b = y[best];
}

static inline U mix(U x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

// Full keys are checked. Bits 121..126 hold safe counts. Bit 127 in a is
// the turn, in b the answer. Larger safe counts bypass the cache.
struct Entry { Bits a = 0, b = 0; };
static_assert(sizeof(Entry) == 32);

struct Move { Bits stone, block; int score; };
[[maybe_unused]] static int generate(Bits self, Bits opp, Move *mv) {
    int cnt = 0;
    for (Bits x = self; x; x &= x-1) {
        int i = ctz(x);
        Bits block = opp & NH[i];
        int gain = pc((self ^ bit(i)) & ~hood(opp ^ block));
        int sc = 100 * pc(block) + 18 * gain - RANK[i];
        int j = cnt++;
        while (j && mv[j-1].score < sc) { mv[j] = mv[j-1]; --j; }
        mv[j] = {bit(i), block, sc};
    }
    return cnt;
}

#ifdef SNORT_RESUME
#ifndef SNORT_SPLIT
#error "SNORT_RESUME requires the split scheduler"
#endif
#include "checkpoint/cursor.hpp"
#endif

#ifdef SNORT_FAST
#include "experimental/fast.hpp"
#else
struct Solver {
    std::vector<Entry> tt;
    U mask;
    U nodes=0, hits=0, bounds=0, equiv=0, term=0;
    bool cut = false;
    const std::atomic<int> *root_result = nullptr;
    std::atomic<U> live_nodes{0}, live_hits{0};

    explicit Solver(int lg) : tt(U{1} << lg), mask(tt.size()-1) {}

    void publish() {
        live_nodes.store(nodes, std::memory_order_relaxed);
        live_hits.store(hits, std::memory_order_relaxed);
    }

    // A,B are remaining legal cells. sa,sb count permanently safe moves.
    // Until the first pass the current B-W equals t (0 for BLACK to move).
    bool dfs(Bits A, Bits B, int sa, int sb, int t) {
        ++nodes;
        if ((nodes & 65535) == 0) {
            publish();
            if (stop.load(std::memory_order_relaxed) ||
                (root_result && root_result->load(std::memory_order_relaxed) != -1)) {
                cut = true;
                return false;
            }
        }
        Bits safeA = A & ~hood(B), safeB = B & ~hood(A);
        A ^= safeA; B ^= safeB;
        sa += pc(safeA); sb += pc(safeB);
        int na = pc(A) + sa, nb = pc(B) + sb;
        // Once a side passes, its opponent takes everything left. If all
        // actions are safe, both sides also collect all their remaining moves.
        if (!A || !B) { ++term; return t + na - nb >= TARGET; }
        if (t + sa - nb >= TARGET) { ++bounds; return true; }
        if (t + na - sb < TARGET) { ++bounds; return false; }

        Entry key;
        Entry *slot = nullptr;
        if (sa < 64 && sb < 64) {
            Bits a = A, b = B;
            canon(a, b);
            a |= Bits(sa) << 121 | Bits(t) << 127;
            b |= Bits(sb) << 121;
            U hash = mix(U(a) + std::rotl(U(b), 23) +
                         std::rotl(U(a >> 64), 41) + std::rotl(U(b >> 64), 13));
            slot = &tt[hash & mask];
            if (slot->a == a && (slot->b & ~RESULT) == b) {
                ++hits;
                return (slot->b & RESULT) != 0;
            }
            key = {a,b};
        }

        Move mv[MAX_CELLS];
        int cnt = generate(t ? B : A, t ? A : B, mv);
        // Superset dominance. If X blocks a superset of Y's opposing actions,
        // playing X leaves Y safe. After playing Y, remove the extra opposing
        // actions that X would have blocked. X is then safe and the two
        // positions are identical up to renaming that safe action. Removing
        // opponent options cannot hurt us: they could ignore the extra options
        // until forced to pass, when extra moves can only improve their score.
        // This covers a waiting move (empty block) whenever any conflict exists.
        bool goal = !t, result = !goal;
        for (int k = 0; k < cnt; ++k) {
            Move m = mv[k];
            bool dominated = false;
            for (int j = 0; j < k; ++j) {
                if ((m.block & mv[j].block) == m.block) { dominated = true; break; }
            }
            if (dominated) { ++equiv; continue; }
            bool r = t
                ? dfs(A ^ m.block, B ^ m.stone, sa, sb, 0)
                : dfs(A ^ m.stone, B ^ m.block, sa, sb, 1);
            if (cut) return false;
            if (r == goal) { result = goal; break; }
        }
        if (slot) {
            if (result) key.b |= RESULT;
            *slot = key;
        }
        return result;
    }
};

#endif

#ifndef SNORT_TEST
#include <condition_variable>

struct Opening {
    int cell = -1, issued = 0, done = 0;
    std::vector<int> replies;
    std::atomic<int> result{-1}; // -1 pending, 0 denied, 1 forced
    U nodes = 0, hits = 0;
    Clock::time_point start;
};

static std::array<Opening, 21> roots;
static int root_count = 0;
static std::mutex lock_state;
static std::condition_variable finished;

static int prepare_jobs() {
    std::vector<int> first;
    for (int r = 0; r <= (N-1)/2; ++r)
        for (int c = r; c <= (N-1)/2; ++c)
            first.push_back(r*N+c);
    std::sort(first.begin(), first.end(), [](int i, int j) {
        return pc(NH[i])*100-RANK[i] > pc(NH[j])*100-RANK[j];
    });
    int jobs = 0;
    for (int i : first) {
        auto &root = roots[root_count++];
        root.cell = i;
        Bits A = BOARD ^ bit(i), B = BOARD ^ NH[i];
        Move mv[MAX_CELLS];
        int count = generate(B, A, mv);
        std::vector<std::pair<Bits,Bits>> seen;
        for (int k = 0; k < count; ++k) {
            Bits a = A & ~mv[k].block, b = B ^ mv[k].stone;
            canon(a, b);
            auto key = std::make_pair(a,b);
            if (std::find(seen.begin(), seen.end(), key) != seen.end()) continue;
            seen.push_back(key);
            root.replies.push_back(ctz(mv[k].stone));
        }
        if (count == 0) root.replies.push_back(-1); // WHITE passes
        jobs += int(root.replies.size());
    }
    return jobs;
}

#ifdef SNORT_SPLIT
#ifndef SNORT_FAST
#error "Build SNORT_SPLIT with SNORT_FAST"
#endif
#include "experimental/split.hpp"
#else
static int cursor = 0;
// Spread work over all openings before assigning extra WHITE replies.
// A single denial settles that opening. BLACK needs every reply to succeed
// on just one opening. Cancelled calls never report a result or cache a cutoff.
static Opening *next_job(int &reply) {
    std::lock_guard<std::mutex> guard(lock_state);
    if (stop.load()) return nullptr;
    for (int k = 0; k < root_count; ++k) {
        auto &root = roots[cursor];
        cursor = (cursor+1) % root_count;
        if (root.result != -1 || root.issued == int(root.replies.size())) continue;
        if (root.issued == 0) root.start = Clock::now();
        reply = root.replies[root.issued++];
        return &root;
    }
    return nullptr;
}

static void work(Solver &s, int /*worker*/) {
    int j;
    while (auto *root = next_job(j)) {
        auto before = s.nodes, h = s.hits;
        s.cut = false;
        s.root_result = &root->result;
        int i = root->cell;
        Bits A = BOARD ^ bit(i), B = BOARD ^ NH[i];
        bool win = j < 0 ? s.dfs(A,B,0,0,1)
                         : s.dfs(A & ~NH[j], B ^ bit(j),0,0,0);
        s.publish();
        std::lock_guard<std::mutex> guard(lock_state);
        if (s.cut || root->result != -1 || stop.load()) continue;
        root->nodes += s.nodes-before;
        root->hits += s.hits-h;
        ++root->done;
        if (win && root->done < int(root->replies.size())) continue;
        root->result = win;
        if (win) stop = true;
        std::cout << "root (" << i/N+1 << "," << i%N+1 << ") "
                  << (win ? "BLACK_CAN_FORCE" : "WHITE_CAN_DENY")
                  << " nodes=" << root->nodes << " hits=" << root->hits
                  << " seconds=" << std::chrono::duration<double>(Clock::now()-root->start).count();
        if (!win && j >= 0) std::cout << " reply=(" << j/N+1 << "," << j%N+1 << ")";
        std::cout << std::endl;
    }
}

#endif

static int number(const char *s) {
    std::size_t used;
    int v = std::stoi(s, &used);
    if (s[used]) throw std::invalid_argument("number");
    return v;
}

int main(int argc, char **argv) {
    int threads, lg;
    try {
        N       = argc > 1 ? number(argv[1]) : 7;
        TARGET  = argc > 2 ? number(argv[2]) : 3;
        threads = argc > 3 ? number(argv[3]) : 8;
        lg      = argc > 4 ? number(argv[4]) : 23;
        if (argc > 5 || N < 1 || N > 11 || TARGET < -121 || TARGET > 121 ||
            threads < 1 || threads > 256 || lg < 10 || lg > 28) throw std::exception{};
    } catch (...) {
        std::cerr << "Usage: " << argv[0]
                  << " [n=7, 1..11] [target=3] [threads=8] [tt_log2=23, 10..28]\n";
        return 2;
    }
    init_board(N);
    int jobs = prepare_jobs();
    threads = std::min(threads, jobs);
    double mib = double(threads) * double(U{1} << lg) * sizeof(Entry) / 1048576.0;
    std::cout << "n=" << N << " target=" << TARGET << " threads=" << threads
              << " root_orbits=" << root_count << " TT_MiB=" << mib
              << " replies=" << jobs << std::endl;

    double previous_time=0;
    U previous_nodes=0, previous_hits=0;
#ifdef SNORT_RESUME
    try {
        snapshot::load(argv[0]);
        front::table.resize(front::capacity);
        previous_time=snapshot::prior_seconds;
        previous_nodes=snapshot::prior_nodes;
        previous_hits=snapshot::prior_hits;
    } catch (const std::exception &e) {
        std::cerr<<e.what()<<std::endl;
        return 2;
    }
#endif
    auto start = Clock::now();
    auto seconds = [&] { return previous_time+std::chrono::duration<double>(Clock::now()-start).count(); };
    std::vector<std::unique_ptr<Solver>> sol;
    std::vector<std::thread> pool;
    try {
        for (int k = 0; k < threads; ++k) sol.emplace_back(std::make_unique<Solver>(lg));
    } catch (const std::bad_alloc&) {
        std::cerr << "Not enough memory; reduce tt_log2 or threads.\n";
        return 2;
    }

    int active = threads;
    const char *path = std::getenv("SNORT_PROGRESS");
#ifdef SNORT_RESUME
    double next_save=seconds()+2.0;
    bool saved=true;
#endif
    auto report = [&] {
        U nodes = previous_nodes, hits = previous_hits;
        for (auto &s : sol) {
            nodes += s->live_nodes.load();
            hits += s->live_hits.load();
        }
#ifdef SNORT_RESUME
        if (pause_search.load()) jobs_changed.notify_all();
        if (seconds()>=next_save || !active) {
            saved=snapshot::save(seconds(),nodes,hits);
            next_save=seconds()+(saved?30.0:2.0);
        }
#endif
        if (!path || !*path) return;
        int done = 0, replies = 0;
        for (int k = 0; k < root_count; ++k) {
            done += roots[k].result != -1;
            replies += roots[k].done;
        }
        std::string tmp = std::string(path) + ".tmp";
        std::ofstream out(tmp);
        out.precision(12);
        out << "seconds=" << seconds() << " nodes=" << nodes << " hits=" << hits
            << " active=" << active << " roots=" << done << " replies=" << replies;
#ifdef SNORT_RESUME
        int subdone=0, subtasks=0;
        for(const auto &b:batches) if(b) {
            subdone+=int(b->denied);
            subtasks+=int(b->moves.size());
        }
        out<<" shared="<<front::shared_hits<<" fifth="<<front::fifth_hits
           <<" helpers="<<front::launched<<" helped="<<front::completed
           <<" used="<<front::helper_hits<<" busy="<<front::busy.size();
        out<<" cp="<<snapshot::generation<<" paths="<<snapshot::saved_paths
           <<" depth="<<snapshot::saved_depth<<" resumes="<<snapshot::resumes
           <<" durable="<<saved<<" subdone="<<subdone<<" subtasks="<<subtasks;
#endif
        out<<"\n";
        out.close();
        if (out) std::rename(tmp.c_str(), path);
    };

    for (int k = 0; k < threads; ++k) {
        pool.emplace_back([&, k] {
            work(*sol[k], k);
            std::lock_guard<std::mutex> guard(lock_state);
            if (--active == 0) finished.notify_one();
        });
    }
    {
        std::unique_lock<std::mutex> guard(lock_state);
        while (active) {
            report();
            finished.wait_for(guard, std::chrono::seconds(2));
        }
        report();
    }
    for (auto &t : pool) t.join();

    U nodes=previous_nodes, hits=previous_hits, bounds=0, term=0, equiv=0;
    for (auto &s : sol) {
        nodes += s->nodes; hits += s->hits; bounds += s->bounds;
        term += s->term; equiv += s->equiv;
    }
    bool black = false, all = true;
    for (int k = 0; k < root_count; ++k) {
        black |= roots[k].result == 1;
        all &= roots[k].result != -1;
    }
    bool complete = black || all;
#ifdef SNORT_RESUME
    if (!complete && pause_search.load()) {
        std::cout<<"paused=1 checkpoint="<<snapshot::generation<<" saved="<<saved
                 <<" nodes="<<nodes<<" seconds="<<seconds()<<std::endl;
        return saved?75:2;
    }
#endif
    double secs = seconds();
    std::cout << "n=" << N << " target=" << TARGET << " complete=" << complete
              << " result=" << (black ? "BLACK_CAN_FORCE" :
                  complete ? "WHITE_CAN_DENY" : "UNKNOWN")
              << " nodes=" << nodes << " hits=" << hits << " bounds=" << bounds
              << " term=" << term << " equiv=" << equiv << " seconds=" << secs
              << " nodes_per_second=" << (secs > 0 ? double(nodes)/secs : 0)
              << std::endl;
    return complete ? 0 : 1;
}
#endif
