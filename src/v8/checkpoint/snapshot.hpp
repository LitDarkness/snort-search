// Included after root and batch definitions. The monitor holds lock_state
// for both scheduling and serialization. No worker-owned table is persisted.
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iomanip>
#include <sstream>
#include <sys/file.h>
#include <unistd.h>

namespace snapshot {
static U generation=0, prior_nodes=0, prior_hits=0, binary_id=0;
static double prior_seconds=0;
static int resumes=0, saved_paths=0, saved_depth=0, saved_done=0;
static constexpr const char *files[] = {"search.state.0","search.state.1"};
static U checksum(const std::string &bytes) {
    U v=14695981039346656037ULL;
    for (unsigned char b : bytes) v=(v^b)*1099511628211ULL;
    return v;
}
static std::string read_all(const char *name) {
    std::ifstream in(name,std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in),{});
}
static void require(bool ok) {
    if (!ok) throw std::runtime_error("checkpoint invalid or incompatible with binary/parameters");
}
static void lock_run(const char *binary) {
    // Kept open until process exit. Never start two writers in one directory.
    int fd=open("search.state.lock",O_CREAT|O_RDWR|O_CLOEXEC,0600);
    if (fd<0 || flock(fd,LOCK_EX|LOCK_NB)<0)
        throw std::runtime_error("cannot lock checkpoint directory");
    auto content=read_all(access("/proc/self/exe",R_OK)==0?"/proc/self/exe":binary);
    require(!content.empty());
    binary_id=checksum(content);
    std::signal(SIGTERM,request_pause);
    std::signal(SIGINT,request_pause);
    std::signal(SIGHUP,request_pause);
}
static void load(const char *binary) {
    lock_run(binary);
    std::string newest;
    bool present=false;
    const char *source=std::getenv("SNORT_IMPORT_FILE");
    if(source){
        require(*source && access(files[0],F_OK)!=0 && access(files[1],F_OK)!=0);
    }
    for (int index=0;index<(source?1:2);++index) {
        const char *file=source?source:files[index];
        if (access(file,F_OK)!=0 && errno==ENOENT) continue;
        present=true;
        auto raw=read_all(file);
        auto pos=raw.find('\n');
        U sum=0, gen=0;
        std::string body = pos==std::string::npos ? "" : raw.substr(pos+1);
        if (!(std::istringstream(raw.substr(0,pos))>>sum) || checksum(body)!=sum ||
            !(std::istringstream(body)>>gen) || !gen) {
            std::cerr<<"Discarding damaged snapshot "<<file<<std::endl;
            continue;
        }
        if (gen>generation) { generation=gen; newest=std::move(body); }
    }
    if (!present){require(!source);return;}
    require(!newest.empty());
    std::istringstream in(newest);
    U id=0;
    int n=0, target=0, count=0;
    std::string tag;
    in>>generation>>tag>>id>>n>>target>>count>>prior_seconds>>prior_nodes>>prior_hits>>resumes;
    // Only this exact pinned HAL solver has the checked move order.
    constexpr U legacy_id=8033485809147049308ULL;
    constexpr U hal_v4=2705390123377288263ULL;
    bool original=source && tag=="SNORT1";
    if(source)require(n==9 && target==3 &&
          ((original && id==legacy_id)||(tag=="SNORT4" && id==hal_v4)||
           (tag=="SNORT5" && id==15431629345048861819ULL)||
           (tag=="SNORT7" && id==13030376659133016989ULL)));
    else require(tag=="SNORT8" && id==binary_id);
    require(in.good() && n==N && target==TARGET &&
            count==root_count && prior_seconds>=0 && prior_hits<=prior_nodes);
    ++resumes;
    const auto version=tag;
    for (int k=0;k<count;k++) {
        auto &r=roots[k];
        int i=-1, outcome=0, num=0, reply=-2;
        double age=0;
        in>>i>>outcome>>r.done>>age>>r.nodes>>r.hits>>reply>>num;
        int limit=int(r.replies.size());
        require(in.good() && r.cell==i && age>=0 && outcome>=-1 && outcome<=1 &&
                r.done>=0 && r.done<=limit && num>=0 && num<=MAX_CELLS);
        require((outcome<0 && r.done<limit) || (outcome==0 && r.done>0) ||
                (outcome==1 && r.done==limit));
        r.result=outcome;
        r.issued=r.done;
        r.start=Clock::now()-std::chrono::duration_cast<Clock::duration>(
                                std::chrono::duration<double>(age));
        if (outcome==1) stop.store(true);
        if (outcome!=-1) {
            std::cout<<"root ("<<i/N+1<<","<<i%N+1<<") "
                     <<(outcome?"BLACK_CAN_FORCE":"WHITE_CAN_DENY")
                     <<" restored=1 nodes="<<r.nodes<<" hits="<<r.hits;
            int j=r.replies.at(r.done-1);
            if (!outcome && j>=0) std::cout<<" reply=("<<j/N+1<<","<<j%N+1<<")";
            std::cout<<std::endl;
        }
        if (!num) continue;
        require(outcome==-1 && reply==r.replies[r.done]);
        auto &b=batches[k];
        b=std::make_shared<Batch>(i,reply);
        ++r.issued;
        require(num==int(b->moves.size()));
        for (auto &job:b->moves) {
            int len=-2;
            in>>len;
            require(in.good() && len>=-1 && len<=N*N);
            Cursor &c=job.cursor;
            if (len==-1) { c.denied=true; ++b->denied; ++saved_done; continue; }
            if (len) { ++saved_paths; saved_depth=std::max(saved_depth,len); }
            c.cells.resize(len);
            for (int &cell:c.cells) {
                in>>cell;
                require(in.good() && cell>=0 && cell<(original?1:3)*N*N);
                if(original)cell+=2*N*N;
            }
            Solver::validate_legacy(job.a,job.b,job.turn,c.cells);
        }
        require(b->denied<b->moves.size());
    }
    in>>tag;
    require(tag=="END");
    if(source)std::cout<<"validated "<<version<<" import paths="<<saved_paths<<std::endl;
    std::cout<<"restored="<<generation<<" nodes="<<prior_nodes<<" paths="<<saved_paths
             <<" depth="<<saved_depth<<" denied="<<saved_done<<" resumes="<<resumes<<std::endl;
}

// Two independent generations. Sync data before rename, then sync the
// containing directory so a sudden loss of power cannot expose a partial file.
static bool commit(const char *dest,const std::string &data) {
    const char *tmp="search.state.tmp";
    int fd=open(tmp,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if (fd<0) return false;
    size_t pos=0;
    while (pos<data.size()) {
        ssize_t n=write(fd,data.data()+pos,data.size()-pos);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { close(fd); return false; }
        pos+=size_t(n);
    }
    int synced=fsync(fd);
    if (close(fd)!=0 || synced!=0 || rename(tmp,dest)!=0) return false;
    int dir=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (dir<0) return false;
    synced=fsync(dir);
    close(dir);
    return synced==0;
}

static bool save(double elapsed,U nodes,U hits) {
    std::ostringstream out;
    out<<std::setprecision(17)<<(generation+1)<<" SNORT8 "<<binary_id<<" "<<N<<" "
       <<TARGET<<" "<<root_count<<" "<<elapsed<<" "<<nodes<<" "<<hits<<" "<<resumes<<"\n";
    int paths=0, depth=0, done=0;
    for (int k=0;k<root_count;k++) {
        auto &r=roots[k];
        auto &b=batches[k];
        double age=r.issued?std::chrono::duration<double>(Clock::now()-r.start).count():0;
        out<<r.cell<<" "<<r.result.load()<<" "<<r.done<<" "<<age<<" "<<r.nodes<<" "
           <<r.hits<<" "<<(b?b->reply:-2)<<" "<<(b?b->moves.size():0)<<"\n";
        if (!b) continue;
        for (const auto &job:b->moves) {
            const auto &c=job.cursor;
            if (c.denied) {out<<"-1\n";++done;continue;}
            int len=int(c.cells.size());
            if (len) {++paths;depth=std::max(depth,len);}
            out<<len;
            for (int cell:c.cells) out<<" "<<cell;
            out<<"\n";
        }
    }
    out<<"END\n";
    auto body=out.str();
    if (!commit(files[(generation+1)%2],std::to_string(checksum(body))+"\n"+body)) {
        std::cerr<<"Cannot save checkpoint: "<<std::strerror(errno)<<std::endl;
        return false;
    }
    ++generation;
    saved_paths=paths; saved_depth=depth; saved_done=done;
    return true;
}
} // namespace snapshot
