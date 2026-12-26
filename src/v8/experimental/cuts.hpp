    U transferred=0,components=0,envelopes=0,mirrorCuts=0,templates=0;
    void stats(){std::cerr<<"sliced="<<sliced<<" parts="<<conclus<<" hit="<<part_hits<<" miss="<<part_miss<<std::endl;std::cerr<<"transfer="<<transferred<<" threats="<<components<<" envelope="<<envelopes<<" mirror="<<mirrorCuts<<" templates="<<templates<<std::endl;}
    // Does some independent set leave at most 'limit' uncovered reserves?
    static bool cover(Bits attackers,Bits reserve,int limit){
        if(pc(reserve)<=limit)return true;
        if(pc(reserve&~hood(attackers))>limit)return false;
        while(attackers){
            int i=ctz(attackers);
            attackers&=attackers-1;
            if((NH[i]&reserve) && cover(attackers&~NH[N*N-1-i],reserve&~NH[i],limit))return true;
        }
        return false;
    }
    static bool mirror(Bits X,Bits Y,int goal){
        if(goal+pc(Y)-pc(X)<=0 || ((N&1)&&(X&bit(N*N/2))))return false;
        Bits table=images(X)[3];
        // Missing isolated replies may be inserted at unit cost. They
        // shift the margin exactly, because safe actions can be banked.
        Bits missing=table&~Y;
        if(missing&hood(X))return false;
        goal-=pc(missing);
        if(goal>0)return true;
        Bits reserve=Y&~table;
        Bits attackers=X&hood(reserve);
        return pc(attackers)<=12 && !cover(attackers,reserve,-goal);
    }
    // Seek a real move that enters a certified defending position.
    // Test raw masks so previously safe stones can also serve as replies.
    static int force_mirror(Bits X,Bits Y,int goal){
        if(pc(X)<goal)return -1;
        for(Bits z=X;z;z&=z-1){
            int i=ctz(z);
            if(mirror(Y&~NH[i],X^bit(i),2-goal))return i;
        }
        return -1;
    }
    // A graph certificate is applicable after ANY bijection to these
    // vertex labels. Try the natural labels, and eight board symmetries.
    static bool certificate(Bits X,Bits Y){
        if(N!=9||pc(X)!=7||pc(Y)!=10)return false;
        auto im=images(X),jm=images(Y);
        for(int k=0;k<8;++k){
            Bits a=im[k],b=jm[k];
            int x=(a&bit(74))?74:77,y=(b&bit(75))?75:76;
            int rows[]={2,8,12,35,50,x,78};
            int cols[]={3,7,8,13,34,44,50,51,y,78};
            Bits r=0,c=0;
            for(int u:rows)r|=bit(u);
            for(int v:cols)c|=bit(v);
            if(a!=r||b!=c)continue;
            #include "template.inc"
            bool valid=true;
            for(int i=0;i<7&&valid;++i){
                unsigned row=0;
                for(int j=0;j<10;++j)if(NH[rows[i]]&bit(cols[j]))row|=1u<<j;
                valid=((row&required[i])==required[i] && !(row&forbidden[i]));
            }
            if(valid)return true;
        }
        return false;
    }


