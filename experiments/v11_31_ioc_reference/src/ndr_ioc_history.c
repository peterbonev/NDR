#include "ndr_ioc_history.h"
int nl_history_match(hr_store *s,const nj_candidate *c){
 if(!s||!hr_is_history(s)||!c||c->status!=NI_CANDIDATE||!c->hits.generation||!c->hits.n||c->hits.n>HR_SOURCES||!c->utc_sec)return 0;
 hr_hits got={0};if(hr_lookup(s,c->type,c->key,c->len,c->utc_sec,&got)!=1||got.generation!=c->hits.generation||got.n!=c->hits.n)return 0;
 for(unsigned i=0;i<got.n;i++)if(got.offsets[i]!=c->hits.offsets[i])return 0;
 return 1;
}
int nl_append_verified(int fd,const nj_object*o,const nk_ledger*l,nk_profile p,nk_read_frame read,void*ctx,hr_store*s,nj_binding*out){
 if(!out)return 0;
 *out=(nj_binding){0};if(!o||!nl_history_match(s,o->candidate))return 0;
 return nk_append_verified(fd,o,l,p,read,ctx,out);
}
