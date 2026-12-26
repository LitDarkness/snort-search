// Exact reuse after B(i), W(j), B(k). Only third-ply tasks enter this
// index, hence the side, stone counts, target and board size are fixed.
// The scheduler lock protects both maps. An in-flight job is never proof.
#include <map>
#include <set>
namespace third {
using Key=std::pair<Bits,Bits>;
struct Source {int i,j;size_t k;};
static std::map<Key,Source> known;
static std::set<Key> active;
static bool ready=false;
static Key key(const Continuation &job){
    Bits a=job.a,b=job.b;
    canon(a,b); // both complete masks under the SAME board symmetry
    return {a,b};
}
static void record(const Continuation &job,int i,int j,size_t k){
    if(job.turn==1 && j>=0)known.emplace(key(job),Source{i,j,k});
}
static void seed(){
    // Reconstruct the winning WHITE batch using done-1, not a guessed
    // centre move. Unfinished batches contribute only proven denials.
    for(int t=0;t<root_count;++t){
        const auto &r=roots[t];
        if(r.result==0){
            int j=r.replies.at(r.done-1);
            Batch all(r.cell,j);
            for(size_t k=0;k<all.moves.size();++k)record(all.moves[k],r.cell,j,k);
        } else if(batches[t]){
            auto &b=*batches[t];
            for(size_t k=0;k<b.moves.size();++k)
                if(b.moves[k].cursor.denied)record(b.moves[k],r.cell,b.reply,k);
        }
    }
    ready=true;
}
}
