// Idle workers solve individual fifth moves while the normal job keeps
// its original DFS order. The cursor suggests work, never a verdict.
// Dropping all helper results at restart cannot invalidate a checkpoint.
namespace front {
static bool assist(Solver &s,std::unique_lock<std::mutex> &lock){
    if(N!=9 || TARGET!=3)return false;
    int best=-100000;
    Bits a=0,b=0;
    int goal=0;
    Key chosen;
    std::shared_ptr<Batch> owner;
    Continuation *parent=nullptr;
    for(int r=0;r<root_count;++r){
        const auto &batch=batches[r];
        if(!batch)continue;
        for(auto &job:batch->moves){
            const auto &path=job.cursor.cells;
            if(!job.running || job.turn!=1 || path.size()<2 ||
               path[0]>=N*N || path[1]>=2*N*N)continue;
            int w=path[0],cur=path[1]%(N*N);
            if(!(job.b&bit(w)))continue;
            Bits black=job.a&~NH[w],white=job.b^bit(w);
            if(!(black&bit(cur)))continue;
            int d0=pc(white&NH[cur]);
            int ahead=0;
            // Prefer near-future high-degree siblings, leaving a small
            // lead for the owner. Use the saved path only for ordering.
            for(int d=d0;d>=2;--d){
                for(Bits m=black;m;m&=m-1){
                    int x=ctz(m);
                    if((d==d0&&x<=cur)||pc(white&NH[x])!=d)continue;
                    ++ahead;
                    int score=d*50-ahead-(ahead<3?30:0)-job.assistants*9;
                    if(score<=best)continue;
                    Bits X=black^bit(x),Y=white&~NH[x];
                    Bits A=X&hood(Y),B=Y&hood(X);
                    int need=2-TARGET+pc(X^A)-pc(Y^B);
                    Key k=key(B,A,need);
                    if(busy.count(k)||lookup(k,false)>=0)continue;
                    int cached=get(k);
                    if(cached>=0){publish(k,cached!=0);continue;}
                    best=score;chosen=k;owner=batch;parent=&job;
                    a=B;b=A;goal=need;
                }
            }
        }
    }
    if(!owner)return false;
    busy.insert(chosen);
    ++parent->assistants;
    ++launched;
    s.replay.clear();s.cursor=nullptr;s.cut=false;
    s.root_result=&owner->cancelled;
    s.parent_done=parent->finished.get();
    lock.unlock();
    bool answer=s.solve(a,b,goal,2);
    s.publish();
    s.parent_done=nullptr;
    s.root_result=nullptr;
    lock.lock();
    busy.erase(chosen);
    --parent->assistants;
    if(!s.cut){publish(chosen,answer,true);++completed;}
    jobs_changed.notify_all();
    return true;
}
}
