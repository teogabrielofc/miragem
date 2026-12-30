#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/types.h>

static int fd;
static int gpid=0;
static void attach_proc(int pid){
    if(ptrace(PTRACE_ATTACH,pid,0,0)<0){ perror("ptrace attach"); return; }
    int st; waitpid(pid,&st,0);
    gpid=pid;
}
static void detach_proc(void){
    if(gpid){ ptrace(PTRACE_DETACH,gpid,0,0); gpid=0; }
}
static int rd(uint32_t a, void *buf, size_t n){ ssize_t r=pread(fd,buf,n,(off_t)a); return r==(ssize_t)n?0:-1; }
static int wr(uint32_t a, const void *buf, size_t n){
    if(!gpid) { fprintf(stderr,"not attached\n"); return -1; }
    const unsigned char *p=buf;
    uint32_t cur=a; size_t left=n;
    while(left){
        uint32_t aligned=cur & ~3u; unsigned off=cur & 3u;
        errno=0; long w=ptrace(PTRACE_PEEKDATA,gpid,(void*)aligned,0);
        if(errno){ perror("ptrace peek"); return -1; }
        unsigned char tmp[4]; memcpy(tmp,&w,4);
        size_t cnt=4-off; if(cnt>left) cnt=left;
        memcpy(tmp+off,p,cnt);
        long nw; memcpy(&nw,tmp,4);
        if(ptrace(PTRACE_POKEDATA,gpid,(void*)aligned,(void*)nw)<0){ perror("ptrace poke"); return -1; }
        cur+=cnt; p+=cnt; left-=cnt;
    }
    return 0;
}
static int getstr_obj(uint32_t obj, char *out, int max, uint32_t *outptr, uint32_t *outlen){
    unsigned char b[24];
    if(obj<0x1000 || rd(obj,b,24)){out[0]=0;return -1;}
    uint32_t ptr,len; memcpy(&ptr,b,4); memcpy(&len,b+4,4);
    if(outptr)*outptr=ptr; if(outlen)*outlen=len;
    if(len>=(uint32_t)max || ptr<0x1000) { out[0]=0; return -1; }
    if(rd(ptr,out,len)){out[0]=0;return -1;}
    out[len]=0; return (int)len;
}
static int setstr_obj(uint32_t obj, const char *s){
    size_t n=strlen(s);
    unsigned char b[24]; if(rd(obj,b,24)) return -1;
    uint32_t ptr,len; memcpy(&ptr,b,4); memcpy(&len,b+4,4);
    if(n<=15){
        // use SSO: pointer = obj+8, len at +4, copy into obj+8
        uint32_t newptr=obj+8;
        memcpy(b,&newptr,4); memcpy(b+4,&n,4);
        memset(b+8,0,16);
        memcpy(b+8,s,n);
        if(wr(obj,b,24)) return -1;
        return 0;
    } else {
        // reuse existing heap buffer if capacity (word at +8) is enough
        uint32_t cap; memcpy(&cap,b+8,4);
        if(ptr==obj+8 || cap<n || len<n && cap<n){ fprintf(stderr,"need heap realloc for len %zu (old ptr %08x len %u cap %u)\n",n,ptr,len,cap); return -2; }
        if(wr(ptr,s,n+1)) return -1; // includes NUL
        memcpy(b+4,&n,4);
        if(wr(obj,b,8)) return -1;
        return 0;
    }
}
static uint32_t find_node(uint32_t root, const char *key, int *found){
    uint32_t cur=root; *found=0;
    while(cur){
        unsigned char b[0x20]; if(rd(cur,b,0x20)) return 0;
        char k[256]; getstr_obj(cur+0x10,k,sizeof(k),0,0);
        int c=strcmp(key,k);
        if(c==0){*found=1; return cur;}
        uint32_t left,right; memcpy(&left,b+8,4); memcpy(&right,b+0xc,4);
        cur = c<0 ? left : right;
    }
    return 0;
}
static void walk(uint32_t node, const char *match){
    if(!node) return;
    unsigned char b[0x40]; if(rd(node,b,0x40)) return;
    uint32_t left,right; memcpy(&left,b+8,4); memcpy(&right,b+0xc,4);
    walk(left,match);
    char k[256],v[1024]; uint32_t kp,klen,vp,vlen;
    getstr_obj(node+0x10,k,sizeof(k),&kp,&klen);
    getstr_obj(node+0x28,v,sizeof(v),&vp,&vlen);
    if(!match || !strcmp(match,k))
        printf("%08x key='%s' val='%s' vstr=%08x vptr=%08x vlen=%u\n",node,k,v,node+0x28,vp,vlen);
    walk(right,match);
}

/* ==================================================================== */
/* 15.3.4: atributos vivem no FlexBuffers /tmp/ipc/plugins/all.attr      */
/* ==================================================================== */
#include <sys/stat.h>
enum { FB_NULL=0, FB_INT=1, FB_UINT=2, FB_FLOAT=3, FB_KEY=4, FB_STRING=5, FB_MAP=9, FB_VECTOR=10, FB_BOOL=26 };
struct fbf { uint8_t *d; size_t n; };
struct fbr { size_t pos; unsigned char type, packed, pw, bw; };
struct fbv { size_t data, size, ew, types, keys, kw; int typed; unsigned char etype; };
struct fbsref { size_t cell, target; };
static struct fbsref *g_frefs; static size_t g_fnr, g_fcap;

static int fbrd_u(const uint8_t *d, size_t n, size_t pos, size_t w, uint64_t *out){
    uint64_t v=0;
    if(!(w==1||w==2||w==4||w==8) || pos>n || n-pos<w) return -1;
    for(size_t i=0;i<w;i++) v |= (uint64_t)d[pos+i] << (8*i);
    *out=v; return 0;
}
static void fbwr_u(uint8_t *d, size_t n, size_t pos, size_t w, uint64_t v){
    if(pos>n || n-pos<w) return;
    for(size_t i=0;i<w;i++) d[pos+i]=(uint8_t)(v>>(8*i));
}
static int fbmk(const struct fbf *f, size_t pos, unsigned pw, unsigned packed, struct fbr *r){
    unsigned type=packed>>2, bw=1u<<(packed&3);
    if(!(pw==1||pw==2||pw==4||pw==8) || type>36 || bw>8) return -1;
    if(pos>f->n || f->n-pos<pw) return -1;
    r->pos=pos; r->type=(unsigned char)type; r->packed=(unsigned char)packed; r->pw=(unsigned char)pw; r->bw=(unsigned char)bw;
    return 0;
}
static int fbroot(const struct fbf *f, struct fbr *r){
    if(f->n<4) return -1;
    unsigned pw=f->d[f->n-1], packed=f->d[f->n-2];
    if(!(pw==1||pw==2||pw==4||pw==8) || f->n<2u+pw) return -1;
    return fbmk(f, f->n-2u-pw, pw, packed, r);
}
static int fbind(const struct fbf *f, const struct fbr *r, size_t *t){
    uint64_t u; if(fbrd_u(f->d,f->n,r->pos,r->pw,&u) || u>r->pos) return -1; *t=r->pos-(size_t)u; return 0;
}
static int fbopen(const struct fbf *f, const struct fbr *r, struct fbv *v){
    size_t t; uint64_t sz;
    memset(v,0,sizeof *v);
    if(fbind(f,r,&t)) return -1;
    v->data=t; v->ew=r->bw;
    if(r->type==FB_VECTOR || r->type==FB_MAP){
        if(t<v->ew || fbrd_u(f->d,f->n,t-v->ew,v->ew,&sz) || sz>f->n) return -1;
        v->size=(size_t)sz; size_t bytes=v->size*v->ew;
        if(bytes>f->n-t) return -1;
        v->types=t+bytes; if(v->types>f->n || f->n-v->types<v->size) return -1;
        if(r->type==FB_MAP){
            uint64_t kw,ku,ks;
            if(t<3*v->ew) return -1;
            if(fbrd_u(f->d,f->n,t-2*v->ew,v->ew,&kw) || fbrd_u(f->d,f->n,t-3*v->ew,v->ew,&ku)) return -1;
            if(!(kw==1||kw==2||kw==4||kw==8) || ku>t-3*v->ew) return -1;
            v->kw=(size_t)kw; v->keys=(t-3*v->ew)-(size_t)ku;
            if(v->keys<v->kw || fbrd_u(f->d,f->n,v->keys-v->kw,v->kw,&ks) || ks!=v->size) return -1;
            if(v->size && v->size>(f->n-v->keys)/v->kw) return -1;
        }
        return 0;
    }
    if(r->type>=11 && r->type<=15){ v->typed=1; v->etype=(unsigned char)(r->type-11+1); }
    else if(r->type==36){ v->typed=1; v->etype=FB_BOOL; }
    else return -1;
    if(t<v->ew || fbrd_u(f->d,f->n,t-v->ew,v->ew,&sz) || sz>f->n) return -1;
    v->size=(size_t)sz; if(v->size>(f->n-t)/v->ew) return -1; return 0;
}
static int fbget(const struct fbf *f, const struct fbv *v, size_t i, struct fbr *r){
    if(i>=v->size) return -1;
    size_t pos=v->data+i*v->ew;
    if(v->typed) return fbmk(f,pos,v->ew,(unsigned)v->etype<<2,r);
    return fbmk(f,pos,v->ew,f->d[v->types+i],r);
}
static int fbkey(const struct fbf *f, const struct fbv *m, size_t i, struct fbr *r){
    if(!m->kw || i>=m->size) return -1;
    return fbmk(f,m->keys+i*m->kw,m->kw,(FB_KEY<<2),r);
}
static int fbstr(const struct fbf *f, const struct fbr *r, size_t *t, size_t *len, size_t *lw){
    size_t tt; uint64_t n;
    if(r->type==FB_KEY){
        if(fbind(f,r,&tt) || tt>=f->n) return -1;
        const uint8_t *z=memchr(f->d+tt,0,f->n-tt); if(!z) return -1;
        if(t)*t=tt;
        if(len)*len=(size_t)(z-(f->d+tt));
        if(lw)*lw=0;
        return 0;
    }
    if(r->type!=FB_STRING) return -1;
    if(fbind(f,r,&tt) || tt<r->bw || fbrd_u(f->d,f->n,tt-r->bw,r->bw,&n) || n>f->n-tt) return -1;
    if(t)*t=tt;
    if(len)*len=(size_t)n;
    if(lw)*lw=r->bw;
    return 0;
}
static int fb_plugin_maps(const struct fbf *f, struct fbv **out, size_t *outn){
    struct fbr root, kr, vr, e; struct fbv m, outer, inner, *maps=NULL; size_t n=0, cap=0;
    if(fbroot(f,&root) || root.type!=FB_MAP || fbopen(f,&root,&m)) return -1;
    for(size_t i=0;i<m.size;i++){
        if(fbkey(f,&m,i,&kr) || fbget(f,&m,i,&vr) || fbopen(f,&vr,&outer) || outer.size<2) continue;
        if(fbget(f,&outer,1,&e) || fbopen(f,&e,&inner) || inner.size<9) continue;
        if(fbget(f,&inner,8,&e) || fbopen(f,&e,&inner) || inner.kw==0) continue;
        if(n==cap){ cap=cap?cap*2:64; maps=realloc(maps,cap*sizeof(*maps)); if(!maps) return -1; }
        maps[n++]=inner;
    }
    *out=maps; *outn=n; return 0;
}
static int fb_find_plugin(const struct fbf *f, const char *pid, struct fbv *attrs){
    struct fbr root, kr, vr, e; struct fbv m, outer, inner;
    if(fbroot(f,&root) || root.type!=FB_MAP || fbopen(f,&root,&m)) return -1;
    for(size_t i=0;i<m.size;i++){
        size_t t,l;
        if(fbkey(f,&m,i,&kr) || fbstr(f,&kr,&t,&l,NULL)) continue;
        if(l==strlen(pid) && !memcmp(f->d+t,pid,l)){
            if(fbget(f,&m,i,&vr) || fbopen(f,&vr,&outer) || outer.size<2) return -1;
            if(fbget(f,&outer,1,&e) || fbopen(f,&e,&inner) || inner.size<9) return -1;
            if(fbget(f,&inner,8,&e) || fbopen(f,&e,attrs) || attrs->kw==0) return -1;
            return 0;
        }
    }
    return -1;
}
static int fb_find_attr(const struct fbf *f, const struct fbv *attrs, const char *key, size_t *idx_out, size_t *cell, size_t *toff){
    struct fbr kr;
    for(size_t i=0;i<attrs->size;i++){
        size_t t,l;
        if(fbkey(f,attrs,i,&kr) || fbstr(f,&kr,&t,&l,NULL)) continue;
        if(l==strlen(key) && !memcmp(f->d+t,key,l)){ *idx_out=i; *cell=attrs->data+i*attrs->ew; *toff=attrs->types+i; return 0; }
    }
    return -1;
}
static void fb_addref(size_t cell, size_t target){
    if(g_fnr==g_fcap){ g_fcap=g_fcap?g_fcap*2:2048; g_frefs=realloc(g_frefs,g_fcap*sizeof(*g_frefs)); }
    g_frefs[g_fnr].cell=cell; g_frefs[g_fnr].target=target; g_fnr++;
}
static int fb_collect(const struct fbf *f){
    struct fbv *maps=NULL; size_t nm=0; g_fnr=0;
    if(fb_plugin_maps(f,&maps,&nm)) return -1;
    for(size_t mi=0;mi<nm;mi++) for(size_t i=0;i<maps[mi].size;i++){
        struct fbr vr; size_t tt;
        if(fbget(f,&maps[mi],i,&vr) || vr.type!=FB_STRING) continue;
        if(fbstr(f,&vr,&tt,NULL,NULL)) continue;
        fb_addref(maps[mi].data+i*maps[mi].ew, tt);
    }
    free(maps); return 0;
}
static size_t fb_refcount(size_t target){ size_t c=0; for(size_t i=0;i<g_fnr;i++) if(g_frefs[i].target==target) c++; return c; }
static int fb_find_value_target(const struct fbf *f, size_t cell, size_t ew, const char *val, size_t *outt){
    size_t vl=strlen(val);
    for(size_t i=0;i<g_fnr;i++){
        size_t t=g_frefs[i].target;
        if(t>=cell || cell-t >= (1ULL << (8*ew))) continue;
        for(size_t lw=1; lw<=4; lw*=2){
            uint64_t n; if(t<lw || fbrd_u(f->d,f->n,t-lw,lw,&n)) continue;
            if(n==vl && !memcmp(f->d+t,val,vl)){ *outt=t; return 0; }
        }
    }
    return -1;
}
static int fb_set_string(struct fbf *f, struct fbv *attrs, const char *key, const char *val){
    size_t idx,cell,toff,t,l,lw; struct fbr vr;
    if(fb_find_attr(f,attrs,key,&idx,&cell,&toff)){ fprintf(stderr,"key %s not found\n",key); return -1; }
    if(fbget(f,attrs,idx,&vr) || vr.type!=FB_STRING){ fprintf(stderr,"key %s not string\n",key); return -1; }
    if(fbstr(f,&vr,&t,&l,&lw) || lw==0) return -1;
    size_t vt;
    if(fb_find_value_target(f,cell,attrs->ew,val,&vt)==0){
        if(vt!=t) fbwr_u(f->d,f->n,cell,attrs->ew,cell-vt);
        return 0;
    }
    size_t nv=strlen(val);
    if(nv>l){ fprintf(stderr,"valor muito longo p/ %s: %zu > %zu\n",key,nv,l); return -1; }
    if(fb_refcount(t)!=1){ fprintf(stderr,"string de %s compartilhada (%zu refs)\n",key,fb_refcount(t)); return -1; }
    fbwr_u(f->d,f->n,t-lw,lw,nv);
    memcpy(f->d+t,val,nv);
    if(nv<l) memset(f->d+t+nv,0,l-nv);
    return 0;
}
static int fb_inject(struct fbf *f, struct fbv *attrs, const char *rk, const char *nk, const char *vk, const char *val){
    size_t ri=0,rcell=0,rtoff=0, vi=0,vcell=0,vtoff=0;
    if(fb_find_attr(f,attrs,rk,&ri,&rcell,&rtoff)){ fprintf(stderr,"rename_key %s not found\n",rk); return -1; }
    if(fb_find_attr(f,attrs,vk,&vi,&vcell,&vtoff)){ fprintf(stderr,"value_key %s not found\n",vk); return -1; }
    (void)vi;
    if(ri+1<attrs->size){
        struct fbr kr; size_t pt,pl,nt,nl; char prev[160]={0}, next[160]={0};
        if(ri>0 && fbkey(f,attrs,ri-1,&kr)==0 && fbstr(f,&kr,&pt,&pl,NULL)==0 && pl<sizeof(prev)) memcpy(prev,f->d+pt,pl);
        if(fbkey(f,attrs,ri+1,&kr)==0 && fbstr(f,&kr,&nt,&nl,NULL)==0 && nl<sizeof(next)) memcpy(next,f->d+nt,nl);
        if((ri>0 && !(strcmp(prev,nk)<0)) || (ri+1<attrs->size && !(strcmp(nk,next)<0))){
            fprintf(stderr,"ordem invalida: %s < %s < %s\n",prev,nk,next); return -1;
        }
    }
    size_t kcell=attrs->keys+ri*attrs->kw, nklen=strlen(nk), found=0;
    for(size_t pos=0; pos+nklen+1<=f->n; pos++){
        if(f->d[pos+nklen]==0 && !memcmp(f->d+pos,nk,nklen)){
            if(pos<kcell && (uint64_t)(kcell-pos) < (1ULL << (8*attrs->kw))){ found=pos; break; }
        }
    }
    if(!found) return -1;
    if(fb_set_string(f,attrs,vk,val)) return -1;
    struct fbr vvr; size_t vt,vl,vlw;
    if(fbget(f,attrs,vi,&vvr) || fbstr(f,&vvr,&vt,&vl,&vlw) || vlw==0) return -1;
    if(vt>rcell || (uint64_t)(rcell-vt) >= (1ULL << (8*attrs->ew))) return -1;
    if((f->d[rtoff]>>2) != FB_STRING) return -1;
    fbwr_u(f->d,f->n,rcell,attrs->ew,rcell-vt);
    fbwr_u(f->d,f->n,kcell,attrs->kw,kcell-found);
    return 0;
}
static int read_file_fb(const char *path, struct fbf *f, int wr){
    FILE *fp=fopen(path, wr?"r+b":"rb"); if(!fp) return -1;
    fseek(fp,0,SEEK_END); long sz=ftell(fp); fseek(fp,0,SEEK_SET);
    if(sz<=0){ fclose(fp); return -1; }
    f->d=malloc((size_t)sz); f->n=(size_t)sz;
    if(!f->d || fread(f->d,1,f->n,fp)!=f->n){ fclose(fp); free(f->d); f->d=NULL; return -1; }
    fclose(fp);
    return 0;
}
static int write_file_fb(const char *path, struct fbf *f){
    FILE *fp=fopen(path,"r+b"); if(!fp) return -1;
    int ok = fwrite(f->d,1,f->n,fp)==f->n && fflush(fp)==0;
    fclose(fp); return ok?0:-1;
}
static const char *all_attr_path(void){
    const char *e=getenv("MIRAGEM_ALL_ATTR");
    return (e&&e[0])?e:"/tmp/ipc/plugins/all.attr";
}
static int valid_plugin_id(const char *s, size_t len){
    if(len<1 || len>=64) return 0;
    for(size_t i=0;i<len;i++){ unsigned char c=(unsigned char)s[i]; if(!(isalnum(c)||c=='.'||c=='_'||c=='-'||c=='+')) return 0; }
    return 1;
}
/* le std::string ID de attr+0x18 via /proc/pid/mem (fd aberto) */
static int new_attr_id(uint32_t attr, char *out, size_t cap){
    unsigned char b[24]; uint32_t ptr,len;
    if(rd(attr+0x18,b,24)) return -1;
    memcpy(&ptr,b,4); memcpy(&len,b+4,4);
    if(len<1 || len>=cap) return -1;
    if(ptr==attr+0x20){ memcpy(out,b+8,len); out[len]=0; }
    else { if(rd(ptr,out,len)) return -1; out[len]=0; }
    return valid_plugin_id(out,len)?0:-1;
}
static int new_attr_layout(uint32_t attr, char *id, size_t idcap){
    unsigned char hdr[0x40]; uint32_t sptr,slen,P;
    if(rd(attr,hdr,sizeof(hdr))) return 0;
    memcpy(&sptr,hdr,4); memcpy(&slen,hdr+4,4);
    if(slen<1||slen>=16||sptr!=attr+8u) return 0;
    for(uint32_t i=0;i<slen;i++){ unsigned char c=hdr[8+i]; if(!(isalnum(c)||c=='+'||c=='/'||c=='='||c=='.'||c=='_'||c=='-')) return 0; }
    if(new_attr_id(attr,id,idcap)) return 0;
    memcpy(&P,hdr+0x38,4);
    if(P<0x1000) return 0;
    {
        unsigned char p4[4]; if(rd(P,p4,4)) return 0;
        uint32_t D; memcpy(&D,p4,4); if(D<0x1000) return 0;
    }
    return 1;
}
static int op_attrdump_new(const char *id){
    const char *ap=all_attr_path(); struct fbf f; struct fbv attrs; struct fbr kr, vr;
    if(read_file_fb(ap,&f,0)){ fprintf(stderr,"nao consegui ler %s\n",ap); return 1; }
    if(fb_find_plugin(&f,id,&attrs)){ fprintf(stderr,"plugin %s nao achado em %s\n",id,ap); free(f.d); return 1; }
    for(size_t i=0;i<attrs.size;i++){
        size_t kt,kl,vt,vl;
        if(fbkey(&f,&attrs,i,&kr) || fbstr(&f,&kr,&kt,&kl,NULL)) continue;
        if(fbget(&f,&attrs,i,&vr)) continue;
        char kb[256], vb[2048]; if(kl>=sizeof(kb)) continue;
        memcpy(kb,f.d+kt,kl); kb[kl]=0;
        if(fbstr(&f,&vr,&vt,&vl,NULL)){ snprintf(vb,sizeof(vb),"%s", vr.type==FB_BOOL?"0":""); vl=strlen(vb); }
        else { if(vl>=sizeof(vb)) vl=sizeof(vb)-1; memcpy(vb,f.d+vt,vl); vb[vl]=0; }
        for(size_t z=0;z<strlen(vb);z++) if(vb[z]=='\n'||vb[z]=='\r') vb[z]=' ';
        printf("%08zx key='%s' val='%s' vstr=0x%zx vptr=0x%zx vlen=%zu\n", (size_t)0, kb, vb, (size_t)0, (size_t)0, vl);
    }
    free(f.d); return 0;
}
static int op_attrset_new(const char *id, const char *key, const char *val){
    const char *ap=all_attr_path(); struct fbf f; struct fbv attrs;
    if(read_file_fb(ap,&f,1)){ fprintf(stderr,"nao consegui abrir %s\n",ap); return 1; }
    if(fb_collect(&f) || fb_find_plugin(&f,id,&attrs)){ fprintf(stderr,"plugin %s nao achado\n",id); free(f.d); return 1; }
    int rc=fb_set_string(&f,&attrs,key,val);
    if(rc==0) rc=write_file_fb(ap,&f);
    free(f.d); free(g_frefs); g_frefs=NULL; g_fnr=g_fcap=0;
    if(rc==0) printf("set attr %s key '%s' -> '%s'\n",id,key,val);
    return rc==0?0:1;
}
static int op_setndk_new(const char *id, const char *path){
    const char *ap=all_attr_path(); struct fbf f; struct fbv attrs;
    if(read_file_fb(ap,&f,1)){ fprintf(stderr,"nao consegui abrir %s\n",ap); return 1; }
    if(fb_collect(&f) || fb_find_plugin(&f,id,&attrs)){ fprintf(stderr,"plugin %s nao achado\n",id); free(f.d); return 1; }
    int rc=-1;
    size_t idx,cell,toff;
    if(fb_find_attr(&f,&attrs,"ndk_app_path",&idx,&cell,&toff)==0){
        rc=fb_set_string(&f,&attrs,"ndk_app_path",path);
    } else {
        const char *vk=NULL;
        const char *cands[3]={"url","privacyUrl","bytecodeURL"};
        for(int i=0;i<3;i++){ if(fb_find_attr(&f,&attrs,cands[i],&idx,&cell,&toff)==0){ vk=cands[i]; break; } }
        if(!vk){ fprintf(stderr,"nenhuma value_key disponivel\n"); free(f.d); return 1; }
        rc=fb_inject(&f,&attrs,"minor_version","ndk_app_path",vk,path);
    }
    if(rc==0) rc=write_file_fb(ap,&f);
    free(f.d); free(g_frefs); g_frefs=NULL; g_fnr=g_fcap=0;
    if(rc==0) printf("setndk %s -> %s\n",id,path);
    return rc==0?0:1;
}

static uint32_t mem_rd32(uint32_t a){ uint32_t v=0; if(rd(a,&v,4)) return 0; return v; }
static int mem_find_node(uint32_t node, uint32_t end, const char *key, int depth, uint32_t *out){
    if(!node || node==end || depth>64) return -1;
    uint32_t l=mem_rd32(node+8), r=mem_rd32(node+12);
    char k[256];
    if(getstr_obj(node+0x10,k,sizeof(k),0,0)>=0 && !strcmp(k,key)){ *out=node; return 0; }
    if(mem_find_node(l,end,key,depth+1,out)==0) return 0;
    return mem_find_node(r,end,key,depth+1,out);
}
/* 15.3.4: atualiza o std::string valor no mapa nativo (D+0xa0) do PluginAttributes.
 * retorno: 0 ok, -2 chave ausente na arvore em memoria, -1 erro. */
static int mem_set_1534(int pid, uint32_t attr, const char *key, const char *val){
    uint32_t P=mem_rd32(attr+0x38); if(P<0x1000) return -1;
    uint32_t D=mem_rd32(P); if(D<0x1000) return -1;
    uint32_t root=mem_rd32(D+0xa8), end=D+0xa4;
    uint32_t node=0;
    if(mem_find_node(root,end,key,0,&node)!=0) return -2;
    attach_proc(pid);
    if(!gpid) return -1;
    int r=setstr_obj(node+0x28,val);
    detach_proc();
    if(r) return -1;
    return 0;
}

int main(int argc,char**argv){
    if(argc<4){fprintf(stderr,"usage: %s pid <layout|attrdump|attrset|setndk|...> args\n",argv[0]);return 1;}
    int pid=atoi(argv[1]); const char*op=argv[2];
    char path[64]; snprintf(path,sizeof(path),"/proc/%d/mem",pid); fd=open(path,O_RDONLY);
    if(fd<0){perror("open mem");return 1;}
    if(!strcmp(op,"layout")){
        uint32_t attr=(uint32_t)strtoul(argv[3],0,0); char id[128];
        printf("%s\n", new_attr_layout(attr,id,sizeof(id))?"1534":"1504");
        return 0;
    }
    if(!strcmp(op,"attrdump")){
        uint32_t attr=(uint32_t)strtoul(argv[3],0,0); char id[128];
        if(new_attr_layout(attr,id,sizeof(id))){
            return op_attrdump_new(id);
        }
        attach_proc(pid); atexit(detach_proc);
        unsigned char b[24]; if(rd(attr,b,24)) return 1;
        uint32_t root; memcpy(&root,b+0x10,4);
        char oid[128]; getstr_obj(attr+0x164,oid,sizeof(oid),0,0);
        printf("attr=%08x root=%08x id='%s'\n",attr,root,oid);
        walk(root, argc>4?argv[4]:NULL);
        return 0;
    }
    if(!strcmp(op,"attrset")){
        if(argc<6){fprintf(stderr,"need attr key val\n");return 1;}
        uint32_t attr=(uint32_t)strtoul(argv[3],0,0); char id[128];
        if(new_attr_layout(attr,id,sizeof(id))){
            int fr=op_attrset_new(id,argv[4],argv[5]);
            int mr=mem_set_1534(pid,attr,argv[4],argv[5]);
            if(mr==0){
                if(fr!=0) printf("set attr %s key '%s' -> '%s' (mem)\n",id,argv[4],argv[5]);
                return 0;
            }
            if(mr==-2) return fr; /* chave nova (ex. ndk_app_path): fica no arquivo/manifest */
            return fr==0?0:1;
        }
        attach_proc(pid); atexit(detach_proc);
        unsigned char b[24]; if(rd(attr,b,24)) return 1;
        uint32_t root; memcpy(&root,b+0x10,4);
        int found=0; uint32_t nd=find_node(root,argv[4],&found);
        if(!found){fprintf(stderr,"key '%s' not found\n",argv[4]);return 2;}
        int r=setstr_obj(nd+0x28,argv[5]);
        if(r){fprintf(stderr,"set failed %d\n",r);return 1;}
        printf("set attr %08x key '%s' -> '%s' at node %08x valstr %08x\n",attr,argv[4],argv[5],nd,nd+0x28);
        return 0;
    }
    if(!strcmp(op,"setndk")){
        if(argc<5){fprintf(stderr,"need attr path\n");return 1;}
        uint32_t attr=(uint32_t)strtoul(argv[3],0,0); char id[128];
        if(!new_attr_layout(attr,id,sizeof(id))){ fprintf(stderr,"layout antigo: use attrset\n"); return 1; }
        int fr=op_setndk_new(id,argv[4]);
        int mr=mem_set_1534(pid,attr,"ndk_app_path",argv[4]);
        if(mr==0 && fr!=0) printf("setndk %s -> %s (mem)\n",id,argv[4]);
        if(mr==0) return 0;
        return fr;
    }
    /* operacoes antigas (15.0.4) */
    attach_proc(pid); atexit(detach_proc);
    if(!strcmp(op,"attrsetid")){
        uint32_t attr=(uint32_t)strtoul(argv[3],0,0); const char*newid=argv[4];
        int r=setstr_obj(attr+0x164,newid);
        if(r){fprintf(stderr,"setid failed %d\n",r);return 1;}
        char chk[128]; getstr_obj(attr+0x164,chk,sizeof(chk),0,0);
        printf("setid %08x -> '%s'\n",attr,chk);
        return 0;
    }
    if(!strcmp(op,"repoprint")){
        uint32_t obj=(uint32_t)strtoul(argv[3],0,0);
        unsigned char b[24]; if(rd(obj+0x20,b,8)) return 1;
        uint32_t root; memcpy(&root,b+4,4);
        printf("repo obj=%08x root=%08x\n",obj,root);
        walk(root, argc>4?argv[4]:NULL);
        return 0;
    }
    if(!strcmp(op,"repokey")){
        uint32_t obj=(uint32_t)strtoul(argv[3],0,0); const char*oldk=argv[4]; const char*newk=argv[5];
        unsigned char b[24]; if(rd(obj+0x20,b,8)) return 1;
        uint32_t root; memcpy(&root,b+4,4);
        int found=0; uint32_t nd=find_node(root,oldk,&found);
        if(!found){fprintf(stderr,"repo key '%s' not found\n",oldk);return 2;}
        int r=setstr_obj(nd+0x10,newk);
        if(r){fprintf(stderr,"repokey set failed %d\n",r);return 1;}
        printf("repo node %08x key '%s' -> '%s'\n",nd,oldk,newk);
        return 0;
    }
    if(!strcmp(op,"strref")){
        uint32_t obj=(uint32_t)strtoul(argv[3],0,0);
        uint32_t ptr=(uint32_t)strtoul(argv[4],0,0);
        uint32_t len=(uint32_t)strtoul(argv[5],0,0);
        unsigned char b[24]; if(rd(obj,b,24)) return 1;
        memcpy(b,&ptr,4); memcpy(b+4,&len,4); memcpy(b+8,&len,4);
        if(wr(obj,b,24)) return 1;
        char chk[512]; uint32_t p2=0,l2=0; getstr_obj(obj,chk,sizeof(chk),&p2,&l2);
        printf("strref %08x -> ptr=%08x len=%u '%s'\n",obj,ptr,len,chk);
        return 0;
    }
    if(!strcmp(op,"rawstr")){
        uint32_t obj=(uint32_t)strtoul(argv[3],0,0); const char*val=argv[4];
        int r=setstr_obj(obj,val);
        if(r){fprintf(stderr,"rawstr failed %d\n",r);return 1;}
        char chk[512]; getstr_obj(obj,chk,sizeof(chk),0,0);
        printf("rawstr %08x -> '%s'\n",obj,chk);
        return 0;
    }
    if(!strcmp(op,"nodekey")){
        uint32_t nd=(uint32_t)strtoul(argv[3],0,0); const char*newk=argv[4];
        int r=setstr_obj(nd+0x10,newk); if(r){fprintf(stderr,"nodekey failed %d\n",r);return 1;}
        char chk[128]; getstr_obj(nd+0x10,chk,sizeof(chk),0,0);
        printf("node %08x key -> '%s'\n",nd,chk);
        return 0;
    }
    fprintf(stderr,"unknown op %s\n",op); return 1;
}
