#ifndef HFX_NDR_TLS_META_H
#define HFX_NDR_TLS_META_H
/* HF-X NDR V11.22: strict bounded TLS-over-TCP metadata, after sorted stream reassembly.
 * No decryption, no crypto library dependency, no payload retention beyond a bounded
 * handshake preview, no plaintext hostname/ALPN export. Untrusted lengths fail closed.
 */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#define HFX_TLS_HELLO_LIMIT 4096u
#define HFX_TLS_RECORD_LIMIT 18432u

typedef struct {
    uint64_t records,handshake_records,appdata_records,encrypted_bytes;
    uint64_t client_hellos,server_hellos,sni_present,alpn_present,ech_advertised;
    uint64_t malformed,oversized_hello,partial_hello,version_tls13,opaque_handshakes;
} HfxTlsStats;
typedef struct {
    uint8_t header[5],header_used,record_type;
    uint16_t remaining;
    uint8_t message_header[4],message_header_used,message_type;
    uint32_t message_remaining,message_total,hello_used;
    uint8_t hello[HFX_TLS_HELLO_LIMIT];
    uint16_t legacy_version,supported_version,cipher_suite;
    uint64_t sni_hash,alpn_hash;
    bool bad,oversized,parsed_hello,sni,alpn,ech;
} HfxTlsDirection;
static uint16_t hfx_tls_be16(const uint8_t *p){return (uint16_t)(((unsigned)p[0]<<8)|p[1]);}
static uint32_t hfx_tls_be24(const uint8_t *p){return ((uint32_t)p[0]<<16)|((uint32_t)p[1]<<8)|p[2];}
static uint64_t hfx_tls_hash_ascii(const uint8_t *p,size_t n,bool lowercase){
    uint64_t h=UINT64_C(14695981039346656037);
    for(size_t i=0;i<n;i++){
        uint8_t c=p[i];if(c<33||c>126)return 0;
        if(lowercase&&c>='A'&&c<='Z')c=(uint8_t)(c+('a'-'A'));
        h=(h^c)*UINT64_C(1099511628211);
    }
    return h;
}
static uint64_t hfx_tls_hash_octets(const uint8_t *p,size_t n){
    uint64_t h=UINT64_C(14695981039346656037);
    for(size_t i=0;i<n;i++)h=(h^p[i])*UINT64_C(1099511628211);
    return h;
}
static bool hfx_tls_extensions(HfxTlsDirection *d,HfxTlsStats *s,const uint8_t *p,size_t n,bool client){
    bool seen_sni=false,seen_alpn=false,seen_ver=false,seen_ech=false;
    size_t off=0;
    while(off<n){
        if(n-off<4)return false;
        uint16_t t=hfx_tls_be16(p+off),l=hfx_tls_be16(p+off+2);off+=4;
        if((size_t)l>n-off)return false;
        const uint8_t *x=p+off;
        if(t==0){
            if(seen_sni)return false;
            seen_sni=true;
            /* TLS 1.2 ServerHello may acknowledge SNI with an empty extension. */
            if(!client){if(l!=0)return false;off+=l;continue;}
            if(l<5||hfx_tls_be16(x)!=(uint16_t)(l-2u))return false;
            size_t j=2;bool got=false;
            while(j<l){
                if(l-j<3)return false;
                uint8_t kind=x[j];uint16_t len=hfx_tls_be16(x+j+1);j+=3;
                if(!len||len>l-j)return false;
                if(kind==0){if(got)return false;got=true;
                    uint64_t h=hfx_tls_hash_ascii(x+j,len,true);if(!h)return false;
                    d->sni_hash=h;d->sni=true;
                }
                j+=len;
            }
            if(!got)return false;
        }else if(t==16){
            if(seen_alpn||l<3||hfx_tls_be16(x)!=(uint16_t)(l-2u))return false;
            seen_alpn=true;size_t j=2;bool first=true;
            while(j<l){
                uint8_t len=x[j++];if(!len||len>l-j)return false;
                if(first){uint64_t h=hfx_tls_hash_octets(x+j,len);
                    d->alpn_hash=h;d->alpn=true;first=false;}
                j+=len;
            }
            if(first)return false;
        }else if(t==43){
            if(seen_ver)return false;
            seen_ver=true;
            if(client){
                if(l<3||x[0]!=(uint8_t)(l-1u)||((l-1u)&1u))return false;
                for(size_t j=1;j<l;j+=2){uint16_t v=hfx_tls_be16(x+j);
                    if((v&0xff00u)==0x0300u&&v>d->supported_version)d->supported_version=v;}
            }else{if(l!=2)return false;d->supported_version=hfx_tls_be16(x);}
        }else if(t==0xfe0d){if(seen_ech)return false;seen_ech=true;d->ech=true;}
        off+=l;
    }
    if(d->sni)s->sni_present++;
    if(d->alpn)s->alpn_present++;
    if(d->ech)s->ech_advertised++;
    return true;
}
static bool hfx_tls_parse_hello(HfxTlsDirection *d,HfxTlsStats *s){
    const uint8_t *p=d->hello;size_t n=d->hello_used,off=0;
    bool client=d->message_type==1;
    if(n<35)return false;
    d->legacy_version=hfx_tls_be16(p);off=34; /* version + random */
    size_t sid=p[off++];if(sid>32||sid>n-off)return false;
    off+=sid;
    if(client){
        if(n-off<2)return false;
        size_t c=hfx_tls_be16(p+off);off+=2;
        if(c<2||(c&1u)||c>n-off)return false;
        off+=c;
        if(n-off<1)return false;
        size_t comp=p[off++];
        if(!comp||comp>n-off)return false;
        off+=comp;
    }else{
        if(n-off<3)return false;
        d->cipher_suite=hfx_tls_be16(p+off);off+=3;
    }
    if(off<n){
        if(n-off<2)return false;
        size_t ext=hfx_tls_be16(p+off);off+=2;
        if(ext!=n-off)return false;
        if(!hfx_tls_extensions(d,s,p+off,ext,client))return false;
    }
    if(client)s->client_hellos++;else s->server_hellos++;
    if(d->supported_version==0x0304u)s->version_tls13++;
    d->parsed_hello=true;
    return true;
}
static void hfx_tls_bad(HfxTlsDirection *d,HfxTlsStats *s){
    if(!d->bad){d->bad=true;s->malformed++;}
}
/* No more than 4096 bytes buffered per TCP direction. Handshake state can span
 * multiple TLS records and incoming TCP chunks. Application records are opaque.
 */
static void hfx_tls_feed(HfxTlsDirection *d,HfxTlsStats *s,const uint8_t *p,size_t n){
    size_t i=0;
    while(i<n&&!d->bad){
        if(d->header_used<5){
            d->header[d->header_used++]=p[i++];
            if(d->header_used<5)continue;
            d->record_type=d->header[0];
            d->remaining=hfx_tls_be16(d->header+3);
            if(d->record_type<20||d->record_type>23||d->header[1]!=3||d->header[2]>4||
               !d->remaining||d->remaining>HFX_TLS_RECORD_LIMIT){hfx_tls_bad(d,s);return;}
            if((d->message_remaining||d->message_header_used)&&d->record_type!=22){hfx_tls_bad(d,s);return;}
        }
        size_t take=n-i;if(take>d->remaining)take=d->remaining;
        if(d->record_type==22&&!d->parsed_hello){
            size_t end=i+take;
            while(i<end&&!d->bad){
                if(!d->message_remaining && d->message_header_used<4){
                    d->message_header[d->message_header_used++]=p[i++];
                    if(d->message_header_used<4)continue;
                    d->message_type=d->message_header[0];
                    d->message_total=hfx_tls_be24(d->message_header+1);
                    d->message_remaining=d->message_total;
                    d->hello_used=0;d->oversized=d->message_total>HFX_TLS_HELLO_LIMIT;
                    if(!d->message_total){hfx_tls_bad(d,s);return;}
                    if(d->oversized&&(d->message_type==1||d->message_type==2))s->oversized_hello++;
                }
                size_t chunk=end-i;if(chunk>d->message_remaining)chunk=d->message_remaining;
                if((d->message_type==1||d->message_type==2)&&!d->oversized){
                    if(chunk>HFX_TLS_HELLO_LIMIT-d->hello_used){hfx_tls_bad(d,s);return;}
                    memcpy(d->hello+d->hello_used,p+i,chunk);d->hello_used+=(uint32_t)chunk;
                }
                i+=chunk;d->message_remaining-=(uint32_t)chunk;
                if(!d->message_remaining){
                    if(d->message_type==1||d->message_type==2){
                        if(d->oversized){d->parsed_hello=true;} /* a HOLD, not a parsed handshake */
                        else if(!hfx_tls_parse_hello(d,s)){hfx_tls_bad(d,s);return;}
                    }else{s->opaque_handshakes++;}
                    d->message_header_used=0;
                    /* The first Hello ends metadata parsing, even within this record. */
                    if(d->parsed_hello)i=end;
                }
            }
        }else i+=take;
        if(d->record_type==23)s->encrypted_bytes+=take;
        d->remaining-=(uint16_t)take;
        if(d->remaining==0){
            s->records++;
            if(d->record_type==22)s->handshake_records++;
            if(d->record_type==23)s->appdata_records++;
            d->header_used=0;
        }
    }
}
static void hfx_tls_finish(const HfxTlsDirection *d,HfxTlsStats *s){
    if(!d->bad&&(d->message_remaining||d->message_header_used||d->header_used))s->partial_hello++;
}
#endif
