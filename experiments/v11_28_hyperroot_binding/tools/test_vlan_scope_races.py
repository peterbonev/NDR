#!/usr/bin/env python3
"""VLAN.5b offline forced-interleaving gate. Never modify production headers."""
import argparse
from pathlib import Path
import subprocess
import sys

HARNESS = r'''
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <stdbool.h>
static void race_hook(unsigned point);
#define main vlan5_sequential_main
#include "vlan_scope_unit.c"
#undef main
static pthread_barrier_t barrier;
static _Thread_local unsigned armed;
static unsigned failures;
static void meet(void){
    int r=pthread_barrier_wait(&barrier);
    assert(r==0||r==PTHREAD_BARRIER_SERIAL_THREAD);
}
static void race_hook(unsigned point){
    if(armed==point){armed=0;meet();meet();}
}
static void result(const char *name,bool ok){
    printf("%s %s\n",ok?"PASS":"FAIL",name);if(!ok)failures++;
}
static void start(pthread_t *t,void *(*fn)(void*),void *arg){
    assert(!pthread_barrier_init(&barrier,NULL,2));
    assert(!pthread_create(t,NULL,fn,arg));meet();
}
static void finish(pthread_t t){
    meet();assert(!pthread_join(t,NULL));assert(!pthread_barrier_destroy(&barrier));
}
typedef struct {HfxAttackIndex *a;HfxTargetKey key;uint64_t ns;} TargetJob;
static void *target_job(void *arg){
    TargetJob *j=arg;armed=1;
    HfxTarget *t=hfx_ai_target_find_at(j->a,&j->key,true,j->ns);
    if(t)hfx_ai_target_unpin(t);
    return NULL;
}
static void fill(HfxAttackIndex *a,HfxTargetKey keys[9],PacketRecord *p){
    assert(hfx_ai_init(a));assert(hfx_ai_target_key(p,&keys[0]));
    HfxTargetKey k=keys[0];
    uint64_t bucket=hfx_ai_target_hash(&k)%(HFX_TARGET_CAP/HFX_TARGET_WAYS);
    unsigned n=1;
    for(uint64_t ns=1;ns<1000000&&n<9;ns++){
        k.domain.namespace_id=ns;
        if(!hfx_ai_target_equal(&k,&keys[0])&&hfx_ai_target_hash(&k)%(HFX_TARGET_CAP/HFX_TARGET_WAYS)==bucket)keys[n++]=k;
    }
    assert(n==9);
    for(unsigned i=0;i<8;i++){
        HfxTarget *t=hfx_ai_target_find_at(a,&keys[i],true,SEC);assert(t);hfx_ai_target_unpin(t);
    }
}
static unsigned target_matches(HfxAttackIndex *a,const HfxTargetKey *k){
    unsigned n=0;
    for(unsigned i=0;i<HFX_TARGET_CAP;i++){
        HfxTarget *t=&a->targets[i];
        if(hfx_ai_target_pin(t)){n+=hfx_ai_target_equal(&t->key,k);hfx_ai_target_unpin(t);}
    }
    return n;
}
static void target_refresh(void){
    HfxAttackIndex a={0};HfxTargetKey k[9];
    PacketRecord p=packet(4,NDR_G01,domain(0,0));fill(&a,k,&p);
    TargetJob j={&a,k[8],SEC+HFX_TARGET_TTL_NS+1};
    pthread_t th;start(&th,target_job,&j);
    HfxTarget *old=hfx_ai_target_find(&a,&k[0],false);assert(old);
    hfx_ai_atomic_max(&old->last_observed_ns,j.ns);hfx_ai_target_unpin(old);
    finish(th);
    old=hfx_ai_target_find(&a,&k[0],false);
    result("target refresh before recycle CAS preserved",old!=NULL);
    if(old)hfx_ai_target_unpin(old);
    hfx_ai_destroy(&a);
}
static void target_duplicate(void){
    HfxAttackIndex a={0};HfxTargetKey k[9];
    PacketRecord p=packet(4,NDR_G01,domain(0,0));fill(&a,k,&p);
    HfxTarget *old=hfx_ai_target_find(&a,&k[0],false);assert(old);
    TargetJob j={&a,k[8],SEC+HFX_TARGET_TTL_NS+1};
    pthread_t th;start(&th,target_job,&j);
    hfx_ai_target_unpin(old);
    HfxTarget *t=hfx_ai_target_find_at(&a,&j.key,true,j.ns);assert(t);hfx_ai_target_unpin(t);
    finish(th);
    unsigned n=target_matches(&a,&j.key);
    printf("target duplicate witness: matches=%u\n",n);
    result("one canonical target after competing recyclers",n==1);
    hfx_ai_destroy(&a);
}
typedef struct {HfxAttackIndex *a;HfxTarget *t;PacketRecord p;uint64_t ns;} SourceJob;
static void *source_job(void *arg){
    SourceJob *j=arg;armed=2;hfx_ai_source_observe(j->a,j->t,&j->p,j->ns);return NULL;
}
static void source_refresh(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=packet(4,NDR_G01,domain(0,0));HfxTarget *t;
    HfxTargetKey k;assert(hfx_ai_target_key(&p,&k));
    t=hfx_ai_target_find_at(&a,&k,true,SEC);assert(t);
    hfx_ai_source_observe(&a,t,&p,SEC);
    HfxSourceKey old={0};old.target_slot=(uint32_t)(t-a.targets);old.target_generation=t->generation;
    old.ip_version=p.ip_version;old.protocol=p.protocol;old.source_port=p.sport;memcpy(old.ip,p.src,16);
    HfxSourceKey next=old;bool found=false;
    for(unsigned i=1;i<=UINT16_MAX;i++){
        next.source_port=(uint16_t)i;
        if(i!=old.source_port&&hfx_ai_source_hash(&old)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS)==hfx_ai_source_hash(&next)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS)){found=true;break;}
    }
    assert(found);SourceJob j={&a,t,p,SEC+HFX_SOURCE_TTL_NS+1};j.p.sport=next.source_port;
    pthread_t th;start(&th,source_job,&j);
    hfx_ai_source_observe(&a,t,&p,j.ns);
    finish(th);unsigned n=0;
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++){
        HfxSource *s=&a.sources[i];
        if(hfx_ai_pin(s)){if(hfx_ai_source_equal(&s->key,&old)&&atomic_load(&s->packets)==2)n++;hfx_ai_unpin(s);}
    }
    result("source refresh before recycle CAS preserved",n==1);
    hfx_ai_target_unpin(t);hfx_ai_destroy(&a);
}
static void source_duplicate(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    PacketRecord p=packet(4,NDR_G01,domain(0,0));HfxTargetKey tk;
    assert(hfx_ai_target_key(&p,&tk));
    HfxTarget *t=hfx_ai_target_find_at(&a,&tk,true,SEC);assert(t);
    HfxSourceKey key={0};key.target_slot=(uint32_t)(t-a.targets);key.target_generation=t->generation;
    key.ip_version=p.ip_version;key.protocol=p.protocol;key.source_port=p.sport;memcpy(key.ip,p.src,16);
    unsigned bucket=(unsigned)(hfx_ai_source_hash(&key)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS));
    uint16_t ports[3]={p.sport,0,0};unsigned count=1;
    for(unsigned i=1;i<=UINT16_MAX&&count<3;i++){
        key.source_port=(uint16_t)i;
        if(i!=ports[0]&&hfx_ai_source_hash(&key)%(HFX_SOURCE_CAP/HFX_SOURCE_WAYS)==bucket)ports[count++]=(uint16_t)i;
    }
    assert(count==3);
    hfx_ai_source_observe(&a,t,&p,SEC);
    p.sport=ports[1];hfx_ai_source_observe(&a,t,&p,SEC);
    /* Baseline source allocation picks the first eligible way. */
    HfxSource *old=&a.sources[bucket*HFX_SOURCE_WAYS];assert(hfx_ai_pin(old));
    assert(old->key.source_port==ports[0]);
    p.sport=ports[2];SourceJob j={&a,t,p,SEC+HFX_SOURCE_TTL_NS+1};
    pthread_t th;start(&th,source_job,&j);
    hfx_ai_unpin(old);hfx_ai_source_observe(&a,t,&p,j.ns);
    finish(th);key.source_port=ports[2];unsigned n=0;
    for(unsigned i=0;i<HFX_SOURCE_CAP;i++){
        HfxSource *x=&a.sources[i];
        if(hfx_ai_pin(x)){n+=hfx_ai_source_equal(&x->key,&key);hfx_ai_unpin(x);}
    }
    printf("source duplicate witness: matches=%u\n",n);
    result("one canonical source after competing recyclers",n==1);
    hfx_ai_target_unpin(t);hfx_ai_destroy(&a);
}
static void *plain_target_job(void *arg){
    TargetJob *j=arg;HfxTarget *t=hfx_ai_target_find_at(j->a,&j->key,true,j->ns);
    if(t){hfx_ai_target_unpin(t);return (void*)j;}
    return NULL;
}
static void generation_pin(void){
    HfxAttackIndex a={0};HfxTargetKey k[9];PacketRecord p=packet(4,NDR_G01,domain(0,0));
    fill(&a,k,&p);HfxTarget *old=hfx_ai_target_find(&a,&k[0],false);assert(old);
    uint64_t gen=old->generation,now=SEC+HFX_TARGET_TTL_NS+1;
    for(unsigned i=1;i<8;i++){
        HfxTarget *t=hfx_ai_target_find(&a,&k[i],false);assert(t);
        hfx_ai_atomic_max(&t->last_observed_ns,now);hfx_ai_target_unpin(t);
    }
    hfx_ai_source_observe(&a,old,&p,SEC);
    /* A real competing recycler while the old generation remains pinned. */
    TargetJob j={&a,k[8],now};pthread_t th;
    void *ret=NULL;assert(!pthread_create(&th,NULL,plain_target_job,&j));assert(!pthread_join(th,&ret));
    result("target pin blocks generation reuse",!ret&&old->generation==gen);
    hfx_ai_target_unpin(old);
    HfxTarget *t=hfx_ai_target_find_at(&a,&k[8],true,now);assert(t);
    result("new generation cannot inherit old source",t==old&&t->generation==gen+1&&source_count(&a,t,0)==0);
    hfx_ai_target_unpin(t);hfx_ai_destroy(&a);
}
typedef struct {HfxAttackIndex *a;PacketRecord p;} AlarmJob;
static void *alarm_job(void *arg){
    AlarmJob *j=arg;armed=3;hfx_ai_after_monitor(j->a,&j->p,NDR_G01,true,SEC);return NULL;
}
static void alarm_mask(void){
    HfxAttackIndex a={0};assert(hfx_ai_init(&a));
    AlarmJob j={&a,packet(4,NDR_G01,domain(0,0))};
    pthread_t th;start(&th,alarm_job,&j);
    hfx_ai_target_recovered(&a,&j.p,NDR_G01);
    finish(th);HfxTarget *t=target(&a,&j.p);
    uint64_t state=atomic_load(&t->episode_state[0]);unsigned mask=atomic_load(&t->active_vectors);
    printf("alarm witness: episode_state=%" PRIu64 " active_mask=%u\n",state,mask);
    result("authoritative episode agrees with active vector",!!(state&1u)==!!(mask&NDR_G01));
    hfx_ai_target_unpin(t);hfx_ai_destroy(&a);
}
typedef struct {Monitor *m;MonitorScope *s;uint64_t ns;} MonitorJob;
static void *recover_job(void *arg){
    MonitorJob *j=arg;armed=4;monitor_recover(j->m,j->s,j->ns);return NULL;
}
static void monitor_refresh(void){
    Monitor m={.threshold_pps=1,.recover_s=2};
    m.entries=calloc(NDR_MONITOR_CAP,sizeof *m.entries);m.episodes=calloc(NDR_MAX_EPISODES,sizeof *m.episodes);assert(m.entries&&m.episodes);
    PacketRecord p=packet(4,NDR_G01,domain(0,0));
    monitor_account(&m,&p,false,SEC,SEC,p.captured_bytes);
    MonitorScope *s=scope(&m,&p);assert(atomic_load(&s->mode)==NDR_MONITOR_HEADERS);
    MonitorJob j={&m,s,4*SEC};pthread_t th;start(&th,recover_job,&j);
    monitor_max_ns(&s->last_observed_ns,j.ns);finish(th);
    result("fresh observation defeats stale inactivity recovery",atomic_load(&s->mode)==NDR_MONITOR_HEADERS&&atomic_load(&m.transitions_close)==0);
    free(m.episodes);free(m.entries);
}
int main(void){
    int rc=vlan5_sequential_main();assert(!rc);
    target_refresh();target_duplicate();source_refresh();source_duplicate();generation_pin();alarm_mask();monitor_refresh();
    printf("VLAN.5b forced-interleaving failures=%u\n",failures);
    return failures?1:0;
}
'''

# Anchors are exact and must be unique in the materialized source.
def edit(path, old, new):
    data=path.read_text()
    if data.count(old)!=1:
        raise RuntimeError(f"anchor drift: {path.name}: {old[:80]}")
    path.write_text(data.replace(old,new,1))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--candidate",action="store_true",help="apply experimental post-CAS freshness checks in scratch tree")
    parser.add_argument("--mode",choices=("native","ubsan","asan","tsan"),default="native")
    args=parser.parse_args()
    root=args.source.resolve();out=args.output.resolve();out.mkdir()
    src=out/"source"
    subprocess.run([sys.executable,str(root/"tools/materialize_engine_vlan3b.py"),str(root),str(src)],check=True)
    import shutil,hashlib
    unit=root/"tests/vlan_scope_unit.c";data=unit.read_bytes()
    if hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()!="d5853f6a74d4930763dd8788c7ca211a69e4ad4b":
        raise RuntimeError("sequential test source drift")
    shutil.copyfile(unit,src/"tests/vlan_scope_unit.c")
    a=src/"src/ndr_attack_index.h";m=src/"src/ndr_scope_monitor.h"
    edit(a,"        unsigned exp=ctl;\n","        if(pass==1)race_hook(1);\n        unsigned exp=ctl;\n")
    edit(a,"        unsigned expected=ctl;\n","        race_hook(2);\n        unsigned expected=ctl;\n")
    edit(a,"    atomic_fetch_or_explicit(&t->active_vectors,vector,memory_order_release);","    race_hook(3);\n    atomic_fetch_or_explicit(&t->active_vectors,vector,memory_order_release);")
    edit(m,"    unsigned expected=NDR_MONITOR_HEADERS;\n","    race_hook(4);\n    unsigned expected=NDR_MONITOR_HEADERS;\n")
    if args.candidate:
        # Reservations and cross-way inspection use SC ordering: two publishers
        # must not both miss one another's BUSY reservation (store buffering).
        edit(a,"&t->control,&exp,HFX_AT_BUSY,\n                memory_order_acq_rel,memory_order_acquire)",
             "&t->control,&exp,HFX_AT_BUSY,\n                memory_order_seq_cst,memory_order_seq_cst)")
        edit(a,"&s->control,&expected,HFX_AT_BUSY,memory_order_acq_rel,memory_order_relaxed)",
             "&s->control,&expected,HFX_AT_BUSY,memory_order_seq_cst,memory_order_seq_cst)")
        edit(a,"        /* Only the BUSY owner may read generation,",'''        /* Fail fast on a competing reservation or matching published key.
         * No spin or owner wait; a busy retry/drop remains observable. */
        bool conflict=(pass==1&&hfx_ai_target_equal(&t->key,key));
        for(unsigned q=0;q<HFX_TARGET_WAYS&&!conflict;q++){
            HfxTarget *other=&a->targets[first+q];
            if(other==t)continue;
            unsigned state=atomic_load_explicit(&other->control,memory_order_seq_cst);
            if(state==HFX_AT_BUSY){conflict=true;break;}
            if((state&3u)==HFX_AT_READY){
                if(!hfx_ai_target_pin(other)){conflict=true;break;}
                conflict=hfx_ai_target_equal(&other->key,key);
                hfx_ai_target_unpin(other);
            }
        }
        if(conflict){
            atomic_store_explicit(&t->control,ctl,memory_order_release);
            atomic_fetch_add_explicit(&a->target_busy,1,memory_order_relaxed);
            return NULL;
        }
        /* Only the BUSY owner may read generation,''')
        edit(a,"        /* While control is BUSY, no reader pins or writes can exist. */",'''        bool conflict=(ctl==HFX_AT_READY&&hfx_ai_source_equal(&s->key,&k));
        for(unsigned q=0;q<HFX_SOURCE_WAYS&&!conflict;q++){
            HfxSource *other=&a->sources[start+q];
            if(other==s)continue;
            unsigned state=atomic_load_explicit(&other->control,memory_order_seq_cst);
            if(state==HFX_AT_BUSY){conflict=true;break;}
            if((state&3u)==HFX_AT_READY){
                if(!hfx_ai_pin(other)){conflict=true;break;}
                conflict=hfx_ai_source_equal(&other->key,&k);
                hfx_ai_unpin(other);
            }
        }
        if(conflict){
            atomic_store_explicit(&s->control,ctl,memory_order_release);
            atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);
            return;
        }
        /* While control is BUSY, no reader pins or writes can exist. */''')
        # Revalidate only after exclusive ownership; don't change the frozen runtime.
        edit(a,"        if(t->generation==UINT64_MAX){",'''        if(pass==1){
            uint64_t fresh=atomic_load_explicit(&t->last_observed_ns,memory_order_acquire);
            if(now_ns<=fresh||now_ns-fresh<=HFX_TARGET_TTL_NS||
               atomic_load_explicit(&t->active_vectors,memory_order_acquire)||
               (atomic_load(&t->episode_state[0])&1u)||
               (atomic_load(&t->episode_state[1])&1u)||
               (atomic_load(&t->episode_state[2])&1u)){
                atomic_store_explicit(&t->control,ctl,memory_order_release);
                atomic_fetch_add_explicit(&a->target_recycle_blocked,1,memory_order_relaxed);
                continue;
            }
        }
        if(t->generation==UINT64_MAX){''')
        edit(a,"        s->key=k;\n",'''        if(ctl==HFX_AT_READY){
            uint64_t fresh=atomic_load_explicit(&s->last_ns,memory_order_acquire);
            if(ns<=fresh||ns-fresh<=HFX_SOURCE_TTL_NS){
                atomic_store_explicit(&s->control,ctl,memory_order_release);
                atomic_fetch_add_explicit(&a->source_busy,1,memory_order_relaxed);
                continue;
            }
        }
        s->key=k;
''')
        # This narrows the monitor race; it does not make the timestamp/mode atomic.
        edit(m,"        monitor_episode_close(m,s,last);",'''        last=atomic_load_explicit(&s->last_observed_ns,memory_order_acquire);
        if(event_ns<=last||event_ns-last<=gap){
            atomic_store_explicit(&s->mode,NDR_MONITOR_HEADERS,memory_order_release);
            return;
        }
        monitor_episode_close(m,s,last);''')
    h=src/"tests/vlan_scope_race_unit.c";h.write_text(HARNESS)
    flags={"native":["-O2"],"ubsan":["-O1","-g","-fsanitize=undefined","-fno-sanitize-recover=all"],"asan":["-O1","-g","-fsanitize=address,undefined","-fno-sanitize-recover=all","-no-pie"],"tsan":["-O1","-g","-fsanitize=thread","-no-pie"]}[args.mode]
    import os
    binary=out/"race_test"
    subprocess.run([os.environ.get("CC","cc"),"-std=c11","-Wall","-Wextra","-Werror","-pedantic","-pthread",*flags,str(h),"-o",str(binary)],check=True)
    return subprocess.run([str(binary)],timeout=60).returncode

if __name__=="__main__":
    sys.exit(main())
