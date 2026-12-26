// Shared, exact verdicts for large subgames. A always denotes the side to
// move. "need" includes all secured actions, so no ply or history belongs
// in this key. Both bitboards and the threshold must match in full.
#include <tuple>
#include <map>
#include <set>
namespace front {
using Key=std::tuple<Bits,Bits,int>;
static Key key(Bits a,Bits b,int need){
    canon(a,b);
    return {a,b,need};
}
struct Slot{Bits a=0,b=0;int need=0;int answer=-1;};
static constexpr size_t capacity=1u<<20;
static std::vector<Slot> table;
static std::array<std::mutex,256> stripes;
static std::atomic<U> shared_hits{}, fifth_hits{}, launched{}, completed{}, helper_hits{};
static std::set<Key> busy; // protected by lock_state
static size_t index(const Key &k){
    auto [a,b,t]=k;
    return mix(U(a)+std::rotl(U(b),13)+std::rotl(U(a>>64),29)+
               std::rotl(U(b>>64),47)+U(t)*0x9e3779b97f4a7c15ULL)&(capacity-1);
}
static int get(const Key &k){
    const size_t i=index(k);
    std::lock_guard<std::mutex> guard(stripes[i%stripes.size()]);
    const auto &s=table[i];
    if(s.answer<0 || s.a!=std::get<0>(k) || s.b!=std::get<1>(k) || s.need!=std::get<2>(k))return -1;
    return s.answer;
}
static void put(const Key &k,bool result){
    auto [a,b,t]=k;
    const size_t i=index(k);
    std::lock_guard<std::mutex> guard(stripes[i%stripes.size()]);
    auto &s=table[i];
    if(s.answer>=0 && s.a==a && s.b==b && s.need==t)assert(s.answer==int(result));
    s={a,b,t,int(result)};
}
// Fifth-move answers stay resident, including those issued to idle workers.
// A separate mutex avoids holding any scheduler lock in the recursion.

static std::mutex fifth_lock;
static std::map<Key,std::pair<bool,bool>> fifth;
static int lookup(const Key &k,bool count=true){
    std::lock_guard<std::mutex> g(fifth_lock);
    auto it=fifth.find(k);
    if(it==fifth.end())return -1;
    if(count){++fifth_hits;if(it->second.second)++helper_hits;}
    return it->second.first;
}
static void publish(const Key &k,bool result,bool helper=false){
    std::lock_guard<std::mutex> g(fifth_lock);
    auto [it,added]=fifth.emplace(k,std::pair{result,helper});
    assert(added||it->second.first==result);
}
}
