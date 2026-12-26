#define SNORT_FAST
#define SNORT_TEST
#include "snort_solver.cpp"
// Independent oracle: count uncovered central neighbours for all subsets
// of second-ring white moves compatible with the history and each other.
static int check(Bits a,Bits b,Bits white,Bits ring,Bits reserve){
    Bits candidates=ring&b;
    int min_left=4;
    for(Bits s=candidates;;s=(s-1)&candidates){
        bool ok=true;
        for(Bits q=s;q;q&=q-1)
            if(s&bit(N*N-1-ctz(q))){ok=false;break;}
        if(ok)min_left=std::min(min_left,pc(reserve&~hood(white|s)));
        if(!s)break;
    }
    bool expected=min_left>=2;
    auto X=images(b),Y=images(a);
    for(int k=0;k<8;k++){
        assert(Solver::mirror(X[k],Y[k],-1)==expected);
        Bits x=X[k]&hood(Y[k]),y=Y[k]&hood(X[k]);
        assert(Solver::mirror(x,y,-1-pc(X[k]^x)+pc(Y[k]^y))==expected);
    }
    return int(expected);
}
int main(){
    for(int n:{7,9,11}){
        init_board(n);
        int c=n*n/2,p=c-2*n;
        Bits two=0,three=0;
        for(int i=0;i<n*n;i++){
            int d=std::abs(i/n-n/2)+std::abs(i%n-n/2);
            if(d==2)two|=bit(i);
            if(d==3)three|=bit(i);
        }
        int count=0,hits=0;
        auto extend=[&](auto &&self,Bits w,Bits b,Bits todo)->void{
            ++count;
            hits+=check(BOARD&~(b|hood(w)),BOARD&~(w|hood(b)),w,two,NH[c]^bit(c));
            while(todo){
                int i=ctz(todo),j=n*n-1-i;
                todo&=todo-1;
                if(!(NH[i]&b)&&!(NH[j]&w))self(self,w|bit(i),b|bit(j),todo);
            }
        };
        extend(extend,bit(p),bit(c)|bit(n*n-1-p),(two|three)^bit(p));
        std::cout<<n<<"x"<<n<<" histories "<<count<<" triggers "<<hits<<" checks "<<count*16<<std::endl;
        assert(count==1440&&hits==146);
    }
}
