#define _POSIX_C_SOURCE 200809L
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
static atomic_uint_fast64_t counter;
static void *worker(void *unused){(void)unused;atomic_fetch_add_explicit(&counter,1,memory_order_relaxed);return NULL;}
int main(void){
    pthread_t thread;atomic_init(&counter,0);
    if(!atomic_is_lock_free(&counter)||pthread_create(&thread,NULL,worker,NULL)||pthread_join(thread,NULL)||atomic_load(&counter)!=1)return 1;
    unsigned char key[32]={0};EVP_PKEY *p=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,key,sizeof key);
    if(!p)return 2;
    EVP_PKEY_free(p);
    printf("PASS toolchain-only: C11 atomics lock-free, pthread, Ed25519 public key, %s\n",OpenSSL_version(OPENSSL_VERSION));return 0;
}
