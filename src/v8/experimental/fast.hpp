// Exact paired search for scoring Snort. The only speculative operation
// is the order in which legal moves and replies are tried. See V5.md.
static constexpr int OFFSET=2;
static constexpr int DELTA=4;
#ifdef SNORT_RESUME
#include "front.hpp"
#endif
struct Solver {
    std::vector<Entry> tt;
    U mask;
    U nodes=0, hits=0, bounds=0, equiv=0, term=0;
    bool cut = false;
    const std::atomic<int> *root_result = nullptr;
    std::atomic<U> live_nodes{0}, live_hits{0};

#ifdef SNORT_RESUME
    const std::atomic<int> *parent_done=nullptr;
    Cursor *cursor = nullptr;
    std::mutex *cursor_lock = nullptr;
    std::vector<int> replay;
    std::array<int,MAX_CELLS> trail{};
#endif
    // Both tables together use exactly 32 * 2^lg bytes.
    static U slots(int lg){return U{1}<<std::max(0,std::min(18,lg-4));}
    explicit Solver(int lg) : tt((U{1}<<lg)-2*slots(lg)), mask((U{1}<<lg)-1), parts(slots(lg)){}

    void publish() {
        live_nodes.store(nodes, std::memory_order_relaxed);
        live_hits.store(hits, std::memory_order_relaxed);
    }

    // A and B now mean mover and opponent. The only other information needed
    // is the threshold. Cache an interval of scores instead of a single bit.
    // The low 121 bits contain complete reduced keys. No collision can turn
    // into a hit. -64 and +63 denote unknown lower and upper bounds.
    static bool matches(const Entry &e, Bits a, Bits b) {
        return (e.a & (bit(121)-1)) == a && (e.b & (bit(121)-1)) == b;
    }
    static U hash(Bits a, Bits b) {
        return mix(U(a) + std::rotl(U(b),23) +
                   std::rotl(U(a >> 64),41) + std::rotl(U(b >> 64),13));
    }

    // A bit in 'two' denotes an action that removes at least two opposing
    // actions, etc. The closed neighbourhood includes the action's own cell.
    struct Degrees {
        Bits two, three, four, five;
        int highest(Bits subset) const {
            if (subset & five) return 5;
            if (subset & four) return 4;
            if (subset & three) return 3;
            if (subset & two) return 2;
            return 1; // only called on nonempty sets of contested actions
        }
    };
    static Degrees degrees(Bits a, Bits b) {
        Bits x = (b & ~LEFT) >> 1, y = (b & ~RIGHT) << 1;
        Bits z = b << N, w = b >> N;
        Bits h = x & y, v = z & w;
        Bits two = ((x ^ y) & (z ^ w)) | h | v;
        Bits three = (h & (z | w)) | (v & (x | y));
        Bits four = h & v;
        return {a & (two | ((x | y | z | w) & b)), a & (three | (two & b)),
                a & (four | (three & b)), a & b & four};
    }

    // A player earns one point per own action secured AND per opposing
    // action removed. Subtract the initial enemy count to get the margin.
    // If one side has degree one throughout, the components are stars.
    // Players draft their weights in descending order. Count alternate
    // entries one layer at a time without building the sorted list.
    static int stars(Degrees centres, int count) {
        int total = 2 * ((count + 1) / 2);
        for (Bits k : {centres.two, centres.three, centres.four, centres.five})
            total += (pc(k) + 1) / 2;
        return total;
    }

    // Minimum guaranteed points for the player to move, given the maximum
    // number q of actions that the opponent can remove on one turn.
    static int guaranteed(int count, int q) {
        switch (q) {
            case 1: return count;
            case 2: return (3*count + 3) / 4;
            case 3: return (2*count + 2) / 3;
            case 4: return (3*count + 4) / 5;
            default: return (count + 1) / 2;
        }
    }


    // h[k] counts opposing actions of degree at least k. Pair each
    // opposing play with a maximum-degree enemy action removed on our
    // immediately preceding turn. See ANALYSIS.md for the loss bound.
    struct Profile {
        int h2,h3,h4,h5;
        explicit Profile(const Degrees &v):
            h2(pc(v.two)),h3(pc(v.three)),h4(pc(v.four)),h5(pc(v.five)) {}
        int lower(int n, int removed=0) const {
            int a=(h2-(removed>=2))/2, b=(h3-(removed>=3))/2;
            int c=(h4-(removed>=4))/2, d=(h5-(removed>=5))/2;
            int loss=std::min({a+b+c+d,(n+2*(b+c+d))/4,
                               (n+c+2*d)/3,(2*n+3*d)/5,n/2});
            return n-loss;
        }
    };

    static inline Bits top(Degrees d,int k){
        switch(k){
            case 5:return d.five;
            case 4:return d.four;
            case 3:return d.three;
            case 2:return d.two;
            default:return BOARD;
        }
    }
    static inline Profile restricted(const Degrees &v,Bits x){
        return Profile({v.two&x,v.three&x,v.four&x,v.five&x});
    }
    static inline int pick(Bits A,const Degrees &v,int db,Bits B){
        Bits x=top(v,db>=3?3:db)&B;
        int i=ctz(x);
        if(!(x&(x-1)))return i;
        int best=-1;
        for(;x;x&=x-1){
            int j=ctz(x);
            int score=100*pc(A&NH[j])+40*pc(B&~hood(A&~NH[j]))+RANK[j];
            if(score>best){best=score;i=j;}
        }
        return i;
    }
#include "cuts.hpp"
#include "pieces.hpp"
    std::vector<Context> contexts=std::vector<Context>(MAX_CELLS+1);

#ifdef SNORT_RESUME
    // Frozen SNORT1 enumeration. Each legacy stack frame has already
    // discharged the preceding siblings in this order. Only its open
    // suffix needs work. Every newly entered subtree runs the new search.
    struct LegacyMove { int cell, score; };
    static int legacy_moves(Bits A,Bits B,int need,LegacyMove *moves){
        int count=0,na=pc(A),nb=pc(B);
        auto u=degrees(A,B),v=degrees(B,A);
        int da=u.highest(A);
        // A singleton attack covered by any stronger attack is dominated.
        // The rest are independent stars. Among those only the largest
        // needs to be considered. Keep exactly one representative of it.
        Bits isolated = B & ~hood(u.two), candidates = u.two;
        if (isolated) {
            Bits choose = (isolated & v.five) ? isolated & v.five :
                          (isolated & v.four) ? isolated & v.four :
                          (isolated & v.three) ? isolated & v.three :
                          (isolated & v.two) ? isolated & v.two : isolated;
            candidates |= bit(ctz(A & NH[ctz(choose)]));
        }
        for (Bits x = candidates; x; x &= x-1) {
            int i = ctz(x);
            Bits block = NH[i] & B;
            int d = pc(block);
            if (d == nb) {  throw std::runtime_error("terminal legacy cursor"); }
            // Two distinct closed neighbourhoods on the grid share at most
            // two cells. Only pairs can still be dominated. Tie-break by id.
            if (d == 2) {
                Bits cover = A & NH[ctz(block)] & NH[ctz(block & (block-1))] & ~bit(i);
                if (cover && (ctz(cover) < i || (cover & u.three))) {
                     continue;
                }
            }
            if (na - guaranteed(nb-d,da) < need) {  continue; }
            // Opponent can play a surviving maximum-degree reply. Its
            // degree is unchanged, so no second board traversal is needed.
            int e = v.highest(B ^ block);
            if (na-e-1 - guaranteed(std::max(0,nb-d-1-da),da) < need) {
                 continue;
            }
            int gain = pc(A & ~hood(B ^ block));
            int score = 100*d + 105*gain - RANK[i]; // ordering only
            int j = count++;
            while (j && moves[j-1].score < score) {
                moves[j] = moves[j-1]; --j;
            }
            moves[j] = {i,score};
        }

        return count;
    }
    static int legacy_index(Bits A,Bits B,int need,int edge,LegacyMove *moves,int &cnt){
        cnt=legacy_moves(A,B,need,moves);
        int first=0;
        while(first<cnt && moves[first].cell!=edge-2*N*N)++first;
        if(first==cnt)throw std::runtime_error("incompatible legacy checkpoint path");
        return first;
    }
    static void validate_legacy(Bits A,Bits B,int t,const std::vector<int>& path){
        Bits a=A&hood(B),b=B&hood(A);
        int goal=TARGET-t-pc(A^a)+pc(B^b);
        if(t){std::swap(a,b);goal=1-goal;}
        for(int edge:path){
            if(edge<2*N*N)break;
            if(!a || !b)throw std::runtime_error("legacy cursor past game end");
            LegacyMove moves[MAX_CELLS];
            int cnt;
            int k=legacy_index(a,b,goal,edge,moves,cnt);
            Bits opp=b&~NH[moves[k].cell],mine=a&hood(opp);
            goal=pc(a)-pc(mine)+1-goal;
            a=opp;b=mine;
        }
    }
    bool legacy_suffix(Bits A,Bits B,int need,int depth){
        LegacyMove moves[MAX_CELLS];
        int cnt;
        int first=legacy_index(A,B,need,replay.at(depth),moves,cnt);
        for(int k=first;k<cnt;k++){
            int i=moves[k].cell;
            trail[depth]=2*N*N+i;
            Bits opp=B&~NH[i],mine=A&hood(opp);
            bool refuted=solve(opp,mine,pc(A)-pc(mine)+1-need,depth+1);
            if(cut)return false;
            if(!refuted)return true;
        }
        return false;
    }
#endif
    // All actions passed to solve are contested. Only actions of the player
    // who just moved can become safe. A surviving opponent had no edge to
    // that move and cannot be adjacent to any newly safe action.
    bool solve(Bits A, Bits B, int need,int depth=0,Bits prior=0) {
#ifdef SNORT_RESUME
        // Replay is deterministic, with an initially empty table. Do not
        // let a table hit in an ancestor misalign the stored search path.
        if (!replay.empty() && depth == int(replay.size())) replay.clear();
#endif
        // A single V5 node may prove many component subgames. Publish
        // resume cursors frequently even when few full-board calls remain.
#ifdef SNORT_RESUME
        constexpr U period=1024;
#else
        constexpr U period=65536;
#endif
        if ((++nodes & (period-1)) == 0) {
            publish();
#ifdef SNORT_RESUME
            const bool pausing = pause_search.load(std::memory_order_relaxed);
            if (cursor && (pausing || !(nodes & ((U{1}<<12)-1)))) {
                std::lock_guard<std::mutex> guard(*cursor_lock);
                if (replay.empty()) cursor->cells.assign(trail.begin(),trail.begin()+depth);
            }
            if (pausing || (parent_done && parent_done->load()!=-1)) { cut = true; return false; }
#endif
            if (stop.load(std::memory_order_relaxed) ||
                (root_result && root_result->load(std::memory_order_relaxed) != -1)) {
                cut = true;
                return false;
            }
        }
#ifdef SNORT_RESUME
        if(!replay.empty() && replay.at(depth)>=2*N*N)
            return legacy_suffix(A,B,need,depth);
#endif
        if (!B) { ++term; return need <= 0; }
        const int na = pc(A), nb = pc(B);
        if (need <= 2-nb || need > na) { ++bounds; return need <= 2-nb; }
        if(depth>0 && depth<=5 && na>=37 && mirror(A,B,need)){
            ++mirrorCuts;return false;
        }
        if(na==7 && nb==10 && need>0 && certificate(A,B)){
            ++templates;return false;
        }
        // Cheap version of the bounds with q=5 on both sides.
        if ((na+1)/2 - nb >= need) { ++bounds; return true; }
        if (na - guaranteed(std::max(0,nb-5),5) < need) { ++bounds; return false; }

        const Degrees u = degrees(A,B), v = degrees(B,A);
        const int da = u.highest(A), db = v.highest(B);
        if (da == 1 || db == 1) {
            ++bounds;
            return (da == 1 ? stars(v,nb) : stars(u,na)) >= need + nb;
        }
        if (guaranteed(na,db) >= need+nb) { ++bounds; return true; }
        if (na - guaranteed(nb-da,da) < need) { ++bounds; return false; }
        // We can elect to remove da opposing actions immediately.
        if (da+1 + guaranteed(std::max(0,na-1-db),db) >= need+nb) {
            ++bounds; return true;
        }

        // Two candidate slots, retaining the larger position on replacement.
        // A whole star is drafted for its size. Equal weights cancel
        // in pairs, even in an arbitrary outside game. Cache the point
        // advantage, since equal games can have different side counts.
        int scoreGoal=2*need-na+nb;
        Bits KA=A,KB=B;
        if(N<=10){
            Bits cx=A&~hood(v.two),cy=v.two&~hood(u.two);
            if(cx|cy){
                KA&=~(cx|hood(cy));
                KB&=~(cy|hood(cx));
                unsigned layers=((pc(cx)^pc(cy))&1)
                    |(((pc(cx&u.two)^pc(cy))&1)<<1)
                    |(((pc(cx&u.three)^pc(cy&v.three))&1)<<2)
                    |(((pc(cx&u.four)^pc(cy&v.four))&1)<<3)
                    |(((pc(cx&u.five)^pc(cy&v.five))&1)<<4);
                KA|=Bits(layers^ (layers>>1))<<112;
                if(!(KA|KB))KA=bit(109);
            }
        }
        // Two adjacent centres, each with just one non-leaf neighbour:
        // either side can take the entire component in one move.
        if(N<=9&&na+nb<=54){
            Bits left=u.two&~degrees(u.two,v.two).two;
            Bits right=v.two&~degrees(v.two,u.two).two;
            Bits piv=left&hood(right);
            while(piv){
                int i=ctz(piv);piv&=piv-1;
                int j=ctz(right&NH[i]);
                Bits a=A&NH[j],b=B&NH[i];
                KA&=~a;KB&=~b;
                KA^=bit(112+pc(a)+pc(b)-2);
            }
            if(!(KA|KB))KA=bit(109);
        }
        U idx = hash(KA,KB) & mask;
        if(idx>=tt.size())idx-=tt.size();
        Entry *p = &tt[idx];
        if (!matches(*p,KA,KB)) {
            Entry *q = &tt[idx ^ 1];
            if (matches(*q,KA,KB) || pc(q->a & BOARD) < pc(p->a & BOARD)) p = q;
        }
        int low = -64, high = 63;
        if (matches(*p,KA,KB)
#ifdef SNORT_RESUME
            && replay.empty()
#endif
        ) {
            low = int(p->a >> 121) - 64;
            high = int(p->b >> 121) - 64;
            if (low != -64 && low >= scoreGoal) { ++hits; return true; }
            if (high != 63 && high < scoreGoal) { ++hits; return false; }
        }

#ifdef SNORT_RESUME
        const bool share = depth<=5 && (na+nb>=90 || N<=7);
        if(share && replay.empty()){
            int answer=front::get(front::key(A,B,need));
            if(answer>=0){++front::shared_hits;return answer!=0;}
        }
#endif
        // Points for the moving side = signed margin + nb.
        // lower(n-r,r) is monotone nonincreasing in removed degree r.
        const Profile enemy(v),self(u);
        const int target=need+nb;
        if(enemy.lower(na)>=target || da+1+enemy.lower(std::max(0,na-1-db),db)>=target){
            ++bounds;return true;
        }
        if(na-self.lower(nb-da,da)<need){++bounds;return false;}
        auto memo=[&](bool result){
#ifdef SNORT_RESUME
            if(share && !prior && !cut)front::put(front::key(A,B,need),result);
#endif
            if (result) low = std::min(62,std::max(low,scoreGoal));
            else high = std::max(-63,std::min(high,scoreGoal-1));
            *p = {KA | (Bits(low+64) << 121), KB | (Bits(high+64) << 121)};
            return result;
        };
        Context &ctx=contexts[depth];
        ctx.count=0;
        Bits exclusions=0;
        // Imported V4 ancestors use their original enumeration. Resume
        // ordinary V5 pruning only after reaching the saved edge.
#ifdef SNORT_RESUME
        const bool fresh=replay.empty();
#else
        constexpr bool fresh=true;
#endif
        if(fresh && na+nb<=upper && na+nb>=lower){
            int delta=2*need-na+nb;
            if(delta>=1 && restrict_parts(A,B,delta,exclusions,ctx)){
                ++bounds;return memo(false);
            }
        }
        Bits isolated=B&~hood(u.two),candidates=u.two;
        if(isolated){
            Bits best=isolated&top(v,v.highest(isolated));
            candidates|=bit(ctz(A&NH[ctz(best)]));
        }
#ifdef SNORT_RESUME
        if(!replay.empty())prior=0;
#endif
        transferred+=pc(prior&candidates);
        candidates &= ~(prior|exclusions);
        // A checkpoint edge is either a normal child i, or a test of
        // move i and its deterministic reply (N*N+i). A failed test
        // still needs the normal child. Never skip that fallback.
#ifdef SNORT_RESUME
        int seek=replay.empty() ? -1 : replay.at(depth);
        auto enter=[&](int edge){
            if(seek!=-1 && seek!=edge)return false;
            seek=-1;
            trail[depth]=edge;
            return true;
        };
#else
        constexpr int seek=-1;
        auto enter=[](int){return true;};
#endif
        bool win=false;
        int oppTarget=na+1-need;
        // Search the high-degree candidates first. All skipped groups are
        // revisited unless the preferred move already supplies a proof.
        Bits hot=da>=3?u.three:u.two;
        int first=-1;

        if(hot&&2*need<=na-nb+DELTA){
            int best=-1;
            for(Bits x=hot;x;x&=x-1){
                int i=ctz(x);
                Bits b=B&~NH[i];
                int score=100*pc(B^b)+40*pc(A&~hood(b))+RANK[i];
                if(score>best){best=score;first=i;}
            }
            Bits b=B&~NH[first],a=A&hood(b);
            int gain=na-pc(a),d=nb-pc(b);
            if(!b){++bounds;return true;}
            int e=v.highest(b);
            if(d+gain+restricted(v,b).lower(pc(a)-e,e)>=target){
                ++bounds;return true;
            }
            if((bit(first)&candidates) && enter(first) && !solve(b,a,gain+1-need,depth+1))win=true;
            if(cut)return false;
            candidates&=~bit(first);
        }
        if(!win){
            int reply=-1;
            Bits witnesses=0;
            int gifts=0,remaining=0;
            Bits certified=0;
            const bool pair=2*need>na-nb+OFFSET;
            for(int d=da;d>=1 && !win;--d){
                Bits group=candidates&top(u,d);
                candidates^=group;
                if(!group)continue;
                if(self.lower(nb-d,d)>=oppTarget){++bounds;break;}
                // A survivor with degree e >= cap suffices to refute
                // the whole group except moves that cover it.
                int cap=oppTarget-1-self.lower(std::max(0,nb-d-1-da),d);
                if(cap<=db){
                    Bits threats=top(v,std::max(1,cap))&B;
                    if(pc(threats)>d){++bounds;continue;}
                    for(;threats && group;threats&=threats-1)group&=NH[ctz(threats)];
                }
                if(pair && group){
                    if(reply<0){
                        reply=pick(A,v,db,B);
                        witnesses=A&~NH[reply];
                        remaining=pc(B&hood(witnesses));
                        gifts=na-pc(witnesses)+nb-remaining;
                    }
                    Bits batch=group&~NH[reply];
                    if(batch){
                        int k=u.highest(witnesses&~certified);
                        if(gifts+restricted(u,witnesses).lower(std::max(0,remaining-d-k),k)>=oppTarget){
                            group^=batch;
                            if(seek==-1)certified|=batch;
                            ++envelopes;
                        }
                    }
                }
                for(Bits x=group;x;x&=x-1){
                    int i=ctz(x);
                    Bits block=NH[i]&B;
                    if(d==2){
                        Bits cover=A&NH[ctz(block)]&NH[ctz(block&(block-1))]&~bit(i);
                        if(cover&&(ctz(cover)<i||(cover&u.three))){++equiv;continue;}
                    }
                    Bits b=B^block,a=A&hood(b);
                    if(!b){win=true;break;}
                    int gain=na-pc(a);
                    int e=v.highest(b);
                    int j=ctz(top(v,e)&b);
                    if(pair){

                        j=(b&bit(reply))?reply:pick(a,v,e,b);
                        e=pc(NH[j]&a);
                    }
                    Bits response=NH[j];
                    Bits a2=a&~response,b2=b&hood(a2);
                    int g=nb-d-pc(b2);
                    Bits permitted=a2 & ~(j==reply?certified:Bits(0));
                    if(a2&&!permitted){
                        if(seek==-1&&j==reply)certified|=bit(i);
                        ++bounds;continue;
                    }
                    Degrees u2=degrees(a2,b2);
                    int d2=a2?u2.highest(permitted):0;
                    const Profile prof2(u2);
                    if(e+g+prof2.lower(std::max(0,pc(b2)-d2),d2)>=oppTarget){
                        if(seek==-1&&pair&&j==reply)certified|=bit(i);
                        ++bounds;continue;
                    }
#ifndef NO_TWO_ROUNDS
                    int cap2=oppTarget-e-g-1-prof2.lower(std::max(0,pc(b2)-d2-1-u2.highest(a2)),d2);
                    if(cap2<=5 && a2){
                        auto v2=degrees(b2,a2);
                        Bits lethal=top(v2,std::max(1,cap2))&b2;
                        if(lethal){
                            Bits safe=permitted;
                            for(;lethal&&safe;lethal&=lethal-1)safe&=NH[ctz(lethal)];
                            if(!safe){
                                if(seek==-1&&pair&&j==reply)certified|=bit(i);
                                ++components;continue;
                            }
                        }
                    }
#endif
                    if(fresh && na+nb<=upper+6 && na+nb>=lower){
                        int rem=2*need-na+nb-gain-d;
                        if(rem>=-3 && after_attack(a,b,i,rem,ctx)){++bounds;continue;}
                    }
#ifdef SNORT_RESUME
                    // A shared proof at the next position is independent of
                    // the chosen reply. Never add it to the set certified for j.
                    const bool fifth=depth==1 && cursor && trail[0]<N*N;
                    if(fifth && seek==-1 && replay.empty()){
                        int known=front::lookup(front::key(b,a,gain+1-need));
                        if(known==1)continue;
                        if(known==0){win=true;break;}
                    }
#endif
                    // The chosen reply is a witness only on success.
                    // Two moves put the original side back on turn.
                    if(pair && enter(N*N+i)){
                        // Commuting witness: if x/reply is a certified loss,
                        // then i/reply/x reaches exactly x/reply/i.
                        Bits skip=(j==reply)?certified:0;
                        bool answered=!solve(a2,b2,need+g-gain,depth+1,skip);
                        if(cut)return false;
                        if(answered){
#ifdef SNORT_RESUME
                            if(fifth)front::publish(front::key(b,a,gain+1-need),true);
#endif
                            if(seek==-1&&j==reply)certified|=bit(i);
                            continue;
                        }
                    }
                    if(enter(i)){
                        win=!solve(b,a,gain+1-need,depth+1);
                        if(cut)return false;
#ifdef SNORT_RESUME
                        if(fifth)front::publish(front::key(b,a,gain+1-need),!win);
#endif
                    }
                    if(win)break;
                }
            }
        }
#ifdef SNORT_RESUME
        if(seek!=-1)throw std::runtime_error("checkpoint edge unavailable");
#endif
        return memo(win);
    }

    bool dfs(Bits A, Bits B, int sa, int sb, int t) {
        Bits a = A & hood(B), b = B & hood(A);
        int target = TARGET - t - sa + sb - pc(A ^ a) + pc(B ^ b);
        Bits X=t?b:a,Y=t?a:b;
        int goal=t?1-target:target;
#ifdef SNORT_RESUME
        if(replay.empty())
#endif
        {
            if(mirror(X,Y,goal)){++mirrorCuts;return t!=0;}
            if(goal>0 && certificate(X,Y)){++templates;return t!=0;}
            if(force_mirror(t?B:A,t?A:B,t?1-(TARGET-t-sa+sb):TARGET-t-sa+sb)>=0){
                ++mirrorCuts;return t==0;
            }
        }
        return t ? !solve(b,a,1-target) : solve(a,b,target);
    }
};




