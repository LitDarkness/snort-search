#define SNORT_FAST
#define SNORT_SPLIT
#define main solver_entry
#include "v8/snort_solver.cpp"
#undef main
#include <map>
#include <set>
#include <sstream>
// Recompute the coverage independently with the production move generator,
// masks and symmetry routines, without reading Python's task list.
using ID=std::pair<Bits,Bits>;
using Plan=std::array<int,4>;
const Plan plans[]={{21,65,29,10},{11,29,61,16},{11,30,65,16},{11,31,69,16}};
struct Task{
    int i,k,x,w;
    Bits A,B;
    std::vector<int> order;
    Task(Plan p):i(p[0]),k(p[1]),x(p[2]),w(p[3]){
        Batch batch(i,40);assert(batch.moves.size()==74);
        assert(std::any_of(roots.begin(),roots.begin()+root_count,[&](auto &r){
            return r.cell==i&&r.replies.at(0)==40;
        }));
        auto &j=batch.moves.at(k);
        assert(j.turn==1&&j.a==(BOARD&~bit(i)&~NH[40]&~bit(x)));
        assert(j.b==(BOARD&~NH[i]&~bit(40)&~NH[x]));
        assert((j.b&bit(w))&&!(j.a&~hood(j.b))&&!(j.b&~hood(j.a)));
        A=j.a&~NH[w];B=j.b^bit(w);
        assert(pc(A)==69&&!(A&~hood(B))&&!(B&~hood(A)));
        assert(2*TARGET>pc(A)-pc(B)+DELTA);
        Solver::Degrees u=Solver::degrees(A,B);
        assert(u.two==A);
        Bits left=A;
        for(int d=5;d>=2;--d){
            Bits group=left&Solver::top(u,d);left^=group;
            for(;group;group&=group-1)order.push_back(ctz(group));
        }
        assert(!left&&order.size()==69);
    }
    ID key(int y)const{
        assert(y>=0&&y<81&&(A&bit(y)));
        Bits a=A^bit(y),b=B&~NH[y];canon(a,b);
        return {a,b};
    }
};
int main(int argc,char**argv){
    init_board(9);TARGET=3;prepare_jobs();
    std::vector<Task> tasks;
    for(auto p:plans)tasks.emplace_back(p);
    std::map<ID,std::string> proofs;
    std::ifstream log("proof23.log");assert(log);
    std::string line;
    while(std::getline(log,line)){
        int i,j,x,w,y,res;U nodes;double age;
        std::istringstream row(line);
        assert(row>>i>>j>>x>>w>>y>>res>>nodes>>age);
        assert(j==40&&!res);
        bool ok=false;
        for(const auto &t:tasks)if(t.i==i&&t.x==x&&t.w==w){
            proofs.emplace(t.key(y),"local/"+std::to_string(x)+"/"+std::to_string(y));
            ok=true;
        }
        assert(ok);
    }
    std::set<std::pair<int,int>> finished;
    for(int m=1;m<argc;m++){
        std::ifstream f(argv[m],std::ios::binary);
        assert(f);std::getline(f,line);
        U expected=std::stoull(line),sum=14695981039346656037ULL;
        std::string body{std::istreambuf_iterator<char>(f),{}};
        for(unsigned char ch:body)sum=(sum^ch)*1099511628211ULL;
        assert(sum==expected);
        std::istringstream in(body);
        U gen,id;std::string tag;int n,t,rc;
        assert(in>>gen>>tag>>id>>n>>t>>rc);
        assert(tag=="SNORT8"&&n==9&&t==3&&rc==15&&id==5030293523991634026ULL);
        std::getline(in,line);
        for(int r=0;r<rc;r++){
            int i,out,done,reply,num;double seconds;U nodes,hits;
            assert(in>>i>>out>>done>>seconds>>nodes>>hits>>reply>>num);
            assert(roots[r].cell==i);
            for(int k=0;k<num;k++){
                int len;assert(in>>len);
                std::vector<int> path(std::max(0,len));
                for(int &e:path)assert(in>>e);
                for(auto &q:tasks)if(q.i==i&&q.k==k){
                    assert(num==74&&reply==40&&done==0&&out==-1);
                    if(len==-1){finished.emplace(i,k);continue;}
                    if(len<2||path[0]!=q.w||path[1]>=162)continue;
                    int pivot=path[1]%81;
                    assert(q.A&bit(pivot));
                    for(int y:q.order){
                        if(y==pivot)break;
                        if(pc(q.B&NH[y])<3)continue;
                        proofs.emplace(q.key(y),"hal/"+std::to_string(gen)+"/"+std::to_string(q.x)+"/"+std::to_string(y));
                    }
                }
            }
        }
        assert(in>>tag&&tag=="END");
    }
    bool full=true;
    std::ofstream out("cross23.csv");out<<"first,third,fourth,fifth,source\n";
    for(const auto &t:tasks){
        int unanswered=0;
        for(int y:t.order){
            auto it=proofs.find(t.key(y));
            std::string ref=it!=proofs.end()?it->second:"open";
            if(ref=="open")++unanswered;
            out<<t.i<<","<<t.x<<","<<t.w<<","<<y<<","<<ref<<"\n";
        }
        std::cout<<"root "<<t.i<<" third "<<t.x<<" covered "<<69-unanswered<<"/69 remote job resolved="<<finished.count({t.i,t.k})<<std::endl;
        if(unanswered&&!finished.count({t.i,t.k}))full=false;
    }
    return full?0:3;
}
