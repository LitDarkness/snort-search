// Try one WHITE reply at a time for each opening. Distribute BLACK's
// continuations among workers. A single winning BLACK continuation refutes
// the reply, while a denial requires every continuation to fail.
// Queue state is protected by lock_state. Only the cancellation flag is
// read from inside the recursive search without that mutex.
struct Continuation {
    Bits a, b;
    int turn;
#ifdef SNORT_RESUME
    Cursor cursor{};
    bool running=false;
    int assistants=0;
    std::shared_ptr<std::atomic<int>> finished=std::make_shared<std::atomic<int>>(-1);
#endif
};
struct Batch {
    std::vector<Continuation> moves;
    size_t issued = 0, denied = 0;
    std::atomic<int> cancelled{-1};
    int reply;

    Batch(int i, int j) : reply(j) {
        Bits A = BOARD ^ bit(i), B = BOARD ^ NH[i];
        if (j < 0) {
            moves.push_back({A,B,1});
            return;
        }
        A &= ~NH[j];
        B ^= bit(j);
        if (!A || !B) {
            moves.push_back({A,B,0});
            return;
        }
        Move choices[MAX_CELLS];
        int count = generate(A,B,choices);
        std::vector<std::pair<Bits,Bits>> seen;
        for (int k=0; k<count; ++k) {
            Bits a = A ^ choices[k].stone, b = B ^ choices[k].block;
            Bits x = a, y = b;
            canon(x,y);
            auto key = std::make_pair(x,y);
            if (std::find(seen.begin(),seen.end(),key) != seen.end()) continue;
            seen.push_back(key);
            moves.push_back({a,b,1});
        }
    }
};

static std::array<std::shared_ptr<Batch>,21> batches;
static std::condition_variable jobs_changed;

#ifdef SNORT_RESUME
#include "../checkpoint/snapshot.hpp"
#include "reuse.hpp"
#include "help.hpp"
#endif
static void work(Solver &s, int worker) {
    const int preferred = worker % root_count;
    std::unique_lock<std::mutex> lock(lock_state);
#ifdef SNORT_RESUME
    if(!third::ready)third::seed();
#endif
    while (!stop.load()) {
#ifdef SNORT_RESUME
        if (pause_search.load(std::memory_order_relaxed)) return;
#endif
        int index = -1;
        bool pending = false;
        for (int offset=0; offset<root_count; ++offset) {
            int k = (preferred + offset) % root_count;
            auto &r = roots[k];
            if (r.result != -1) continue;
            pending = true;
            if (!batches[k]) {
                if (!r.issued) r.start = Clock::now();
                batches[k] = std::make_shared<Batch>(r.cell,r.replies.at(r.issued++));
            }
            auto &b=*batches[k];
#ifdef SNORT_RESUME
            // Skip duplicates that are being evaluated, without blocking
            // unrelated later jobs. Each worker occupies one actual slot.
            b.issued=0;
            while(b.issued<b.moves.size()){
                auto &next=b.moves[b.issued];
                if(!next.cursor.denied && !next.running &&
                   (next.turn!=1 || !third::active.count(third::key(next))))break;
                ++b.issued;
            }
#endif
            if(b.issued < b.moves.size()){
                index = k;
                break;
            }
        }
        if (!pending) return;
        if (index < 0) {
#ifdef SNORT_RESUME
            if(front::assist(s,lock))continue;
            jobs_changed.wait_for(lock,std::chrono::seconds(2));
#else
            jobs_changed.wait(lock);
#endif
            continue;
        }
        auto &r = roots[index];
        // Retain this batch even if another worker advances the opening.
        auto batch = batches[index];
        auto &job = batch->moves[batch->issued++];
#ifdef SNORT_RESUME
        job.running=true;
        s.cursor = &job.cursor;
        s.cursor_lock = &lock_state;
        s.replay = job.cursor.cells;
#endif
        bool borrowed=false;
#ifdef SNORT_RESUME
        auto pos=third::key(job);
        if(job.turn==1){
            auto it=third::known.find(pos);
            if(it!=third::known.end()){
                borrowed=true;
                std::cout<<"reuse dst="<<r.cell<<","<<batch->reply<<","<<batch->issued-1
                         <<" src="<<it->second.i<<","<<it->second.j<<","<<it->second.k
                         <<" cursor="<<s.replay.size()<<std::endl;
                s.replay.clear();
            } else third::active.insert(pos);
        }
#endif
        lock.unlock();
        U before = s.nodes, h = s.hits;
        s.cut = false;
        s.root_result = &batch->cancelled;
        bool win = !borrowed && s.dfs(job.a,job.b,0,0,job.turn);
        s.root_result = nullptr;
#ifdef SNORT_RESUME
        s.cursor = nullptr;
#endif
        s.publish();
        lock.lock();
#ifdef SNORT_RESUME
        job.running=false;
        job.finished->store(1);
        if(job.turn==1 && !borrowed){
            third::active.erase(pos);
            if(!s.cut && !win)
                third::record(job,r.cell,batch->reply,size_t(&job-batch->moves.data()));
            jobs_changed.notify_all();
        }
#endif

        if (stop.load() || r.result != -1) continue;
        r.nodes += s.nodes-before;
        r.hits += s.hits-h;
        if (s.cut || batch != batches[index]) continue;
#ifdef SNORT_RESUME
        job.cursor.denied = !win;
        job.cursor.cells.clear();
#endif
        if (!win && ++batch->denied < batch->moves.size()) continue;
        batch->cancelled.store(1);
        batches[index].reset();
        ++r.done;
        jobs_changed.notify_all();
        if (win && r.done < int(r.replies.size())) continue;

        r.result = win;
        if (win) stop = true;
        int i = r.cell, j = batch->reply;
        std::cout << "root (" << i/N+1 << "," << i%N+1 << ") "
                  << (win ? "BLACK_CAN_FORCE" : "WHITE_CAN_DENY")
                  << " nodes=" << r.nodes << " hits=" << r.hits
                  << " seconds=" << std::chrono::duration<double>(Clock::now()-r.start).count();
        if (!win && j >= 0) std::cout << " reply=(" << j/N+1 << "," << j%N+1 << ")";
        std::cout << std::endl;
    }
}
