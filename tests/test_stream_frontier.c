#define _POSIX_C_SOURCE 200809L
#include "ndr_stream_frontier.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    const uint64_t s=HFX_WM_SECOND,w[]={10*s,15*s};XiFrontier f;
    assert(xi_front_init(&f,4,w));assert(!xi_front_stop(&f,true));assert(!xi_front_publish(&f,2,0));
    assert(xi_front_publish(&f,1,1*s));assert(xi_front_publish(&f,2,11*s));XiFrontView v=xi_front_view(&f);
    assert(xi_front_eligible(v,0,1,s)==XI_WINDOW&&xi_front_eligible(v,1,1,s)==XI_WAIT);
    assert(xi_front_eligible(v,0,1,s+1)==XI_WAIT&&xi_front_eligible(v,0,3,s)==XI_WAIT);
    assert(xi_front_publish(&f,3,16*s));v=xi_front_view(&f);
    assert(xi_front_eligible(v,1,1,s)==XI_WINDOW&&xi_front_eligible(v,1,1,s+1)==XI_WAIT);
    assert(xi_front_eligible(v,0,2,11*s)==XI_WAIT&&xi_front_pressure(&f));v=xi_front_view(&f);
    assert(xi_front_eligible(v,1,3,16*s)==XI_PRESSURE&&xi_front_eligible(v,1,4,16*s)==XI_WAIT);
    assert(!xi_front_publish(&f,4,15*s));assert(xi_front_publish(&f,4,16*s));assert(xi_front_stop(&f,true));v=xi_front_view(&f);
    assert(xi_front_eligible(v,0,4,16*s)==XI_EOF&&!xi_front_stop(&f,false)&&!xi_front_publish(&f,5,20*s));
    assert(xi_front_init(&f,4,w)&&xi_front_publish(&f,1,0)&&xi_front_stop(&f,false));v=xi_front_view(&f);
    assert(xi_front_eligible(v,1,1,0)==XI_ABORT&&xi_front_eligible(v,0,2,0)==XI_WAIT&&!xi_front_stop(&f,true));
    assert(xi_front_init(&f,0,w)&&xi_front_stop(&f,true));assert(xi_front_eligible(xi_front_view(&f),0,1,0)==XI_WAIT);
    XiHold h={{1,1,24,0,1,0,1,60,60},1};assert(xi_hold_valid(&h,1));h.mask=3;assert(xi_hold_valid(&h,1));h.mask=2;assert(!xi_hold_valid(&h,1));h.mask=1;h.e.source=1;assert(!xi_hold_valid(&h,1));
    FILE *p=tmpfile();assert(p&&fwrite("abc",1,3,p)==3&&!fflush(p));XiScan scan={0};assert(!fstat(fileno(p),&scan.identity));XiEntry e={1,1,0,0,0,0,1,3,3};char b[3];assert(xi_checked_read(fileno(p),&scan,&e,b,sizeof b)&&!memcmp(b,"abc",3));assert(!xi_checked_read(fileno(p),&scan,&e,b,2));assert(fwrite("d",1,1,p)==1&&!fflush(p));assert(!xi_checked_read(fileno(p),&scan,&e,b,sizeof b));assert(!fclose(p));
    puts("PASS exact window boundaries, unpublished rank refusal, pressure, abort, EOF, HOLD shape and source mutation");return 0;
}
