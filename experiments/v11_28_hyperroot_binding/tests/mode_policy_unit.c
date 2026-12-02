#include "../src/ndr_mode_policy.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

static void config_test(void){
    HfxModeConfig c={0};
    assert(hfx_mode_start(&c,false,false)==HFX_MODE_READY);
    assert(hfx_mode_start(&c,true,true)==HFX_MODE_AUTHORITY_DISABLED);
    assert(!hfx_mode_parse(&c,"auto")&&!c.specified);
    assert(hfx_mode_parse(&c,"off")&&c.specified&&c.mode==HFX_MODE_OFF);
    assert(!hfx_mode_parse(&c,"on")&&!hfx_mode_parse(&c,"off"));
    HfxModeConfig on={0};assert(hfx_mode_parse(&on,"on"));
    assert(hfx_mode_start(&on,false,false)==HFX_MODE_FORENSIC_UNREADY);
    assert(hfx_mode_start(&on,true,false)==HFX_MODE_FORENSIC_UNREADY);
    assert(hfx_mode_start(&on,false,true)==HFX_MODE_READY); /* simulated readiness only */
    HfxModeConfig invalid={.mode=(HfxMode)9};
    assert(hfx_mode_start(&invalid,false,true)==HFX_MODE_BAD_CONFIG);
    assert(hfx_mode_start(NULL,false,true)==HFX_MODE_BAD_CONFIG);
    puts("PASS default OFF, explicit modes, duplicate and invalid flags, legacy authority denial, unready ON denial");
}
static void matrix_test(void){
    for(unsigned alarm=0;alarm<2;alarm++)for(unsigned rule=0;rule<2;rule++){
        HfxModePlan off=hfx_mode_plan(HFX_MODE_OFF,alarm,rule);
        HfxModePlan on=hfx_mode_plan(HFX_MODE_ON,alarm,rule);
        assert(off.raise_alarm==on.raise_alarm&&on.raise_alarm==(bool)alarm);
        assert(off.header_analysis==on.header_analysis&&on.header_analysis==(bool)alarm);
        assert(off.finding==on.finding&&on.finding==(alarm?(rule?HFX_FINDING_RECOGNIZED:HFX_FINDING_CANDIDATE):HFX_FINDING_NONE));
        assert(off.allow_payload_skip==(bool)alarm&&!on.allow_payload_skip);
        assert(!off.preserve_raw&&!off.forensic_seal_required&&on.preserve_raw&&on.forensic_seal_required);
        assert(!hfx_mode_evidence_complete(off,0,true,true));
        assert(hfx_mode_evidence_complete(on,0,true,true));
        assert(!hfx_mode_evidence_complete(on,0,false,true));
        assert(!hfx_mode_evidence_complete(on,0,true,false));
    }
    puts("PASS 8 mode/alarm/rule combinations, identical operational decisions, ON never permits payload skipping");
}
static void raw_test(void){
    uint8_t bytes[128],saved[128];for(size_t i=0;i<sizeof bytes;i++)bytes[i]=(uint8_t)(i^0x5a);
    memcpy(saved,bytes,sizeof saved);
    HfxModePlan off=hfx_mode_plan(HFX_MODE_OFF,true,false),on=hfx_mode_plan(HFX_MODE_ON,true,false);
    HfxRawView v={.bytes=bytes,.captured_len=128,.wire_len=128,.available_len=128,.original_ns=100,
                  .receive_utc_ns=200,.receive_mono_ns=300,.source_id=1,.interface_id=2,.section_id=3,.original_timestamp_present=true,.original_timestamp_required=true};
    assert(!hfx_mode_raw_flags(off,&v)&&!hfx_mode_raw_flags(on,&v));
    v.available_len=64;
    assert(!hfx_mode_raw_flags(off,&v));assert(hfx_mode_raw_flags(on,&v)==HFX_RAW_INCOMPLETE_READ);
    HfxModePlan normal=hfx_mode_plan(HFX_MODE_OFF,false,false);
    assert(hfx_mode_raw_flags(normal,&v)==HFX_RAW_INCOMPLETE_READ);
    v.captured_len=64;assert(hfx_mode_raw_flags(on,&v)==HFX_RAW_SOURCE_TRUNCATION);
    assert(hfx_mode_raw_flags(off,&v)==HFX_RAW_SOURCE_TRUNCATION);
    v.wire_len=32;assert(hfx_mode_raw_flags(on,&v)&HFX_RAW_BAD_LENGTH);
    v.wire_len=128;v.captured_len=128;v.available_len=128;v.bytes=NULL;
    assert(hfx_mode_raw_flags(on,&v)&HFX_RAW_BAD_LENGTH);v.bytes=bytes;
    v.receive_mono_ns=0;assert(hfx_mode_raw_flags(on,&v)==HFX_RAW_CLOCK_MISSING);v.receive_mono_ns=300;
    v.original_ns=0;assert(!hfx_mode_raw_flags(on,&v)); /* Unix epoch is valid. */
    v.original_timestamp_present=false;assert(hfx_mode_raw_flags(on,&v)==HFX_RAW_CLOCK_MISSING);
    v.original_timestamp_required=false;assert(!hfx_mode_raw_flags(on,&v));
    for(unsigned bit=0;bit<7;bit++)assert(!hfx_mode_evidence_complete(on,1u<<bit,true,true));
    assert(hfx_mode_raw_flags(on,NULL)==HFX_RAW_BAD_LENGTH);
    assert(on.raise_alarm&&on.finding==HFX_FINDING_CANDIDATE);
    assert(!memcmp(bytes,saved,sizeof bytes));
    puts("PASS raw frame view, exact-byte preservation by policy, source truncation, partial read, bad lengths, missing clocks and all integrity flags deny complete evidence");
}
static void corpus_test(void){
    uint8_t bytes[256],saved[256];unsigned alarms=0,forensic_holds=0;
    for(uint32_t n=1;n<=65536;n++){
        for(size_t i=0;i<sizeof bytes;i++)bytes[i]=(uint8_t)(n+i);
        memcpy(saved,bytes,sizeof bytes);
        bool alarm=(n&1u)!=0,rule=(n&2u)!=0;
        HfxModePlan a=hfx_mode_plan(HFX_MODE_OFF,alarm,rule),b=hfx_mode_plan(HFX_MODE_ON,alarm,rule);
        HfxRawView v={.bytes=bytes,.captured_len=256,.wire_len=256,.available_len=(n%3u)?256u:64u,
                      .original_ns=n,.receive_utc_ns=n+1u,.receive_mono_ns=n+2u,.original_timestamp_present=true};
        unsigned f=hfx_mode_raw_flags(b,&v);
        assert(a.raise_alarm==b.raise_alarm&&a.finding==b.finding&&a.header_analysis==b.header_analysis);
        assert(!b.allow_payload_skip&&b.preserve_raw);
        assert(hfx_mode_evidence_complete(b,f,true,true)==(v.available_len==v.captured_len));
        assert(!memcmp(bytes,saved,sizeof bytes));
        alarms+=alarm;forensic_holds+=f!=0;
    }
    assert(alarms==32768&&forensic_holds==21845);
    printf("PASS 65536 synthetic frame policy decisions, %u identical alarms per mode, %u incomplete forensic frames held, no byte changes\n",alarms,forensic_holds);
}
int main(void){config_test();matrix_test();raw_test();corpus_test();return 0;}
