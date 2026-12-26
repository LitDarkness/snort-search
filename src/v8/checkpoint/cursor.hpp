// A negamax node reaches candidate k only after all earlier candidates
// have been refuted. Saving k on each ancestor therefore captures every
// proven sibling without a memory dump of the transposition table.
#include <csignal>
struct Cursor {
    std::vector<int> cells;
    bool denied = false;
};
static std::atomic<bool> pause_search{false};
static_assert(std::atomic<bool>::is_always_lock_free);
static void request_pause(int) { pause_search.store(true, std::memory_order_relaxed); }
