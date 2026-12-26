    // Certified upper bounds for A's point advantage, scaled by Q.
    // cost + tempo when A starts, cost - cap + floor when B starts.
    // raw bounds the first attack even without a local counter-move.
    // See V5.md for the disjoint-union induction and separator proof.
    static constexpr int lower=8,upper=86,limit=22,Q=8;
    int splitLimit=limit;
    struct Price {int cost,tempo,cap,floor,raw;};
    static inline int sec(Price c){
        return c.cost-c.cap+c.floor;
    }
    static inline Price combine(Price l,Price r){
        if(l.cap<r.cap || (l.cap==r.cap&&l.tempo<r.tempo))std::swap(l,r);
        return {l.cost+r.cost,std::max(l.tempo,r.tempo),l.cap,std::max(l.floor,r.tempo),std::max(l.raw,r.raw)};
    }
    static inline int claim(Price c,int p){
        if(c.cost>p+c.cap)return c.cost-p;
        return c.cost-p-c.cap+c.floor;
    }
    struct PartKey{Bits a=0,b=0; Price price={};};
    std::vector<PartKey> parts;
    static_assert(sizeof(PartKey)==64);
    U part_hits=0, part_miss=0, conclus=0;
    static Bits moves(Bits a,Bits b){
        return degrees(a,b).two;
    }
    struct Divide { Bits a,b; };
    std::vector<Divide> splits;
    U sliced=0;


    void init_splits(){
        for(int m=0;m<2;++m){
            for(int i=1;i<N;++i){
                Bits block=0;
                for(int j=0;j<N*N;j++){
                    int x=j/N,y=j%N;
                    int pos=m?y:x;
                    if(pos<i)block|=bit(j);
                }
                splits.push_back({block,BOARD^block});
            }
        }
    }
    Price divide(Bits A,Bits B,int s){
        ++sliced;
        if(splits.empty())init_splits();
        // Remove only B vertices incident to both parts. Each removed
        // vertex and each newly secure A action costs one point.
        int best=100000;
        Bits keep=0;
        for(auto [l,r]:splits){
            Bits x=A&l,z=A&r;
            if(!x||!z)continue;
            Bits u=B&hood(x),v=B&hood(z);
            int loss=pc(u&v);
            int n1=pc(x)+pc(u)-loss,n2=s-n1-loss;
            int larger=std::max(n1,n2);
            int score=8*loss+larger+std::max(0,larger-splitLimit);
            if(score<best){best=score;keep=u^v;}
        }
        assert(best<100000);
        Bits a=A&hood(keep);
        Price p=value(a,keep);
        p.cost+=Q*(s-pc(a)-pc(keep));
        return p;
    }
    Price value(Bits A,Bits B){
        if(!A)return {0,0};
        Price ans{};
        while(A){
            Bits a=A&-A,b;
            while(true){
                b=hood(a)&B;
                Bits x=hood(b)&A;
                if(x==a)break;
                a=x;
            }
            auto z=piece(a,b);
            ans=combine(ans,z);
            A^=a; B^=b;
        }
        return ans;
    }
    Price piece(Bits A,Bits B){
        int a=pc(A),b=pc(B),s=a+b;
        if(a==1 || b==1)return {0,Q*s,Q*s,0,Q*s};
        auto &row=parts[hash(A,B)&(parts.size()-1)];
        if(row.a==A&&row.b==B){++part_hits;return row.price;}
        ++part_miss;
        if(s>splitLimit){
            Price res=divide(A,B,s);
            row={A,B,res};
            return res;
        }
        // Singleton attacks in a connected non-star are dominated.
        // For every remaining A option we can either use the child's
        // cost or take its certified reply before returning to A.
        Price opts[limit];
        int nl=0,peak=-100000;
        for(Bits x=moves(A,B);x;x&=x-1){
            Bits Y=B&~NH[ctz(x)],X=A&hood(Y);
            Price c=value(X,Y);
            c.cost+=(s-pc(X)-pc(Y))*Q;
            opts[nl++]=c;peak=std::max(peak,c.cost);
        }
        Price res{100000,0,0,0,0};
        for(Bits y=moves(B,A);y;y&=y-1){
            Bits X=A&~NH[ctz(y)],Y=B&hood(X);
            Price c=value(X,Y);
            int v=c.cost-(s-pc(X)-pc(Y))*Q;
            // B can pay p-v towards the hottest outside threat.
            // Round half-point constraints up, including negative ones.
            int p=v+c.tempo;
            int t=0;
            for(int i=0;i<nl && p<=res.cost;++i){
                auto x=opts[i];
                int b=(v+x.cost+1)>>1;
                int forced=std::max(x.cost-x.cap,(v+x.cost-x.cap+x.floor+1)>>1);
                p=std::max(p,std::min(b,forced));
            }
            if(p>res.cost)continue;
            for(int i=0;i<nl;++i)t=std::max(t,claim(opts[i],p));
            assert(t<=p-v);
            if(p<res.cost || t<res.tempo || (t==res.tempo&&v+c.tempo<sec(res)))
                res={p,t,p-v,c.tempo,std::max(0,peak-p)};
        }

        row={A,B,res};
        return res;
    }


    // Prefix/suffix summaries avoid re-evaluating untouched components.
    struct Atom{Bits a,b;Price p,rest;};
    struct Context{
        Atom atoms[MAX_CELLS/2+1];
        int count;
    };
    bool restrict_parts(Bits A,Bits B,int delta,Bits &certified,Context &ctx){
        Price total{};
        while(A){
            Bits a=A&-A,b;
            while(true){
                b=hood(a)&B;
                Bits x=hood(b)&A;
                if(x==a)break;
                a=x;
            }
            auto z=piece(a,b);
            ctx.atoms[ctx.count++]={a,b,z,total};
            total=combine(total,z);
            A^=a; B^=b;
        }
        if(total.cost+total.tempo<delta*Q){++conclus;return true;}
        Price tail{};
        for(int i=ctx.count;i-->0;){
            Atom &h=ctx.atoms[i];
            if(total.cost+h.p.raw<delta*Q)certified|=h.a;
            h.rest=combine(h.rest,tail);
            tail=combine(tail,h.p);
        }
        return false;
    }
    static inline int reply_bound(Price x,Price y){
        return x.cost+y.cost+std::min(std::max(x.floor,y.tempo)-x.cap,std::max(y.floor,x.tempo)-y.cap);
    }
    bool after_attack(Bits a,Bits b,int i,int rem,const Context &ctx){
        if(ctx.count<=1)return sec(value(a,b))<rem*Q;
        int k=0;
        while(!(ctx.atoms[k].a&bit(i)))++k;
        auto &h=ctx.atoms[k];
        return reply_bound(value(a&h.a,b&h.b),h.rest)<rem*Q;
    }
