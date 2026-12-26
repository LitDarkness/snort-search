#define SNORT_FAST
#define SNORT_SPLIT
#define SNORT_RESUME
#define main solver_main
#include "snort_solver.cpp"
#undef main
#include <random>
// Check idle-worker computations against literal negamax on small
// subsets of a 9x9 board. No symmetry, TT, pass compression or pruning.
static int brute(Bits a,Bits b){
    if(!a||!b)return pc(a)-pc(b);
    int m=-100;
    for(Bits x=a;x;x&=x-1){
        int i=ctz(x);
        Bits y=b;
        for(Bits z=b;z;z&=z-1){
            int j=ctz(z);
            if(abs(i/9-j/9)+abs(i%9-j%9)<=1)y^=bit(j);
        }
        m=std::max(m,1-brute(y,a^bit(i)));
    }
    return m;
}
int main(){
    init_board(9); TARGET=3;prepare_jobs();
    front::table.resize(front::capacity);
    Solver solver(13);
    auto batch=std::make_shared<Batch>(31,39);
    batches[1]=batch;
    auto &job=batch->moves[0];
    job.running=true;
    int total=0,yes=0;
    std::mt19937 rng(548724);
    std::unique_lock<std::mutex> guard(lock_state);
    for(int rep=0;rep<2000;rep++){
        int base=(rng()%7)*9+rng()%7;
        Bits box=0;
        for(int k:{0,1,2,9,10,11,18,19,20})box|=bit(base+k);
        Bits a=box,b=box;
        for(int i=0;i<3;i++)a&=~bit(base+9*(rng()%3)+rng()%3);
        for(int i=0;i<3;i++)b&=~bit(base+9*(rng()%3)+rng()%3);
        int w=ctz(b);
        Bits black=a&~NH[w],white=b^bit(w);
        if(!black)continue;
        int cur=ctz(black);
        for(Bits x=black;x;x&=x-1)if(pc(NH[ctz(x)]&white)>pc(NH[cur]&white))cur=ctz(x);
        job.a=a;job.b=b;job.cursor.cells={w,cur+81*int(rep%2)};
        front::fifth.clear();
        while(front::assist(solver,guard)){}
        for(const auto &[key,val]:front::fifth){
            bool found=false;
            for(Bits z=black;z;z&=z-1){
                int m=ctz(z); Bits X=black^bit(m),Y=white&~NH[m];
                Bits A=X&hood(Y),B=Y&hood(X);
                auto expected=front::key(B,A,-1+pc(X^A)-pc(Y^B));
                if(expected!=key)continue;
                assert(val.first==(brute(Y,X)>=-1));
                found=true;
            }
            assert(found);++total;yes+=val.first;
        }
        assert(!job.assistants&&front::busy.empty());
    }
    assert(total>1000 && yes && yes<total);
    std::cout<<"helper proof audit "<<total<<" verdicts, "<<yes<<" successful defenses\n";
}
