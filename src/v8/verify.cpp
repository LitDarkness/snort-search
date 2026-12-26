#define SNORT_FAST
#define SNORT_TEST
#include "snort_solver.cpp"
#include <random>
// Unpruned reference negamax. Use compact vertex indices and direct
// Manhattan distance. No dominance, pass compression or score bounds.
struct Oracle {
    unsigned near[16]{};
    int count;
    std::vector<signed char> values;
    void configure(const std::vector<int> &cells){
        count=int(cells.size());
        values.assign(size_t(1)<<(2*count),100);
        for(int i=0;i<count;i++){
            near[i]=0;
            for(int j=0;j<count;j++)
                if(std::abs(cells[i]/N-cells[j]/N)+std::abs(cells[i]%N-cells[j]%N)<=1)
                    near[i]|=1u<<j;
        }
    }
    int value(unsigned a,unsigned b){
        if(!a || !b)return int(std::popcount(a))-int(std::popcount(b));
        auto &v=values[(a<<count)|b];
        if(v!=100)return v;
        int best=-99;
        for(unsigned x=a;x;x&=x-1){
            int i=std::countr_zero(x);
            best=std::max(best,1-value(b&~near[i],a^(1u<<i)));
        }
        v=static_cast<signed char>(best);
        return best;
    }
};
int main(int argc,char**){
    init_board(9);
    Solver proofs(10);
    for(int w:{75,76}){
        Bits a=BOARD,b=BOARD;
        int t=0;
        for(int i:{40,22,65,38,11,42,72,58,26,15,46,4,20,16,70,33,45,53,68,57,30,60,27,80,0,w}){
            Bits &x=t?b:a,&y=t?a:b;
            assert(x&bit(i));
            x^=bit(i); y&=~NH[i]; t^=1;
        }
        TARGET=3;
        auto A=images(a),B=images(b);
        for(int k=0;k<8;k++)assert(!proofs.dfs(A[k],B[k],0,0,0));
    }
    assert(proofs.templates==16);
    TARGET=1;
    assert(proofs.dfs(BOARD^bit(40),BOARD^NH[40],0,0,1));
    assert(proofs.mirrorCuts==1);
    std::cout<<"16 template cases and center mirror passed\n";
    std::mt19937 rng(1549);
    Oracle ref;
    long long checks=0;
    for(int n:{3,4,5,7,9,11}){
        init_board(n);
        Solver solver(14);
        if(argc>1)solver.splitLimit=6;
        for(int round=0;round<(n==3?1:24);round++){
            std::vector<int> cells;
            for(int i=0;i<n*n;i++)cells.push_back(i);
            if(n!=3){
                std::shuffle(cells.begin(),cells.end(),rng);
                int c=cells.front();
                if(round%2)std::stable_sort(cells.begin(),cells.end(),[&](int i,int j){
                    auto d=[&](int x){return std::abs(x/n-c/n)+std::abs(x%n-c%n);};
                    return d(i)<d(j);
                });
                cells.resize(11);
            }
            ref.configure(cells);
            unsigned mask=(1u<<cells.size())-1;
            for(unsigned z=0;z<(n==3?1u<<18:400u);z++){
                unsigned a=n==3?z&mask:(rng()|rng())&mask;
                unsigned b=n==3?z>>9:(rng()|rng())&mask;
                Bits A=0,B=0;
                for(unsigned j=0;j<cells.size();j++){
                    if(a&(1u<<j))A|=bit(cells[j]);
                    if(b&(1u<<j))B|=bit(cells[j]);
                }
                int expected=ref.value(a,b);
                Bits x=A&hood(B),y=B&hood(A);
                auto q=solver.value(x,y);
                int correction=pc(A^x)-pc(B^y);
                int upper=(2*(expected-correction)-pc(x)+pc(y))*Solver::Q;
                int second=(2*(-ref.value(b,a)-correction)-pc(x)+pc(y))*Solver::Q;
                if(upper>q.cost+q.tempo||second>solver.sec(q)){
                    std::cerr<<"bad price "<<n<<" "<<z<<" "<<a<<" "<<b<<" "<<upper<<" "<<second<<" "<<q.cost<<" "<<q.tempo<<std::endl;return 2;
                }
                for(int t:{0,1}){
                    int margin=t?1-ref.value(b,a):expected;
                    for(int target:{margin,margin+1,int(rng()%15)-7}){
                        TARGET=target;
                        if(solver.dfs(A,B,0,0,t)!=(margin>=target)){
                            std::cerr<<"mismatch "<<n<<" "<<a<<" "<<b<<" "<<t<<" "<<margin<<" "<<target<<"\n";
                            return 1;
                        }
                        ++checks;
                    }
                }
            }
        }
        std::cout<<n<<"x"<<n<<" cumulative comparisons "<<checks<<" passed\n";
    }
}
