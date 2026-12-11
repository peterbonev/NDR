#ifndef NDR_INDEX_SORT_H
#define NDR_INDEX_SORT_H
/* Included after XiEntry and xi_cmp. Independent in-place slices. */
static inline void xi_swap(XiEntry*a,XiEntry*b){XiEntry t=*a;*a=*b;*b=t;}
static inline void xi_insertion(XiEntry*a,size_t n){
    for(size_t i=1;i<n;i++){XiEntry x=a[i];size_t j=i;while(j&&xi_cmp(&x,&a[j-1])<0){a[j]=a[j-1];j--;}a[j]=x;}
}
static inline void xi_sift(XiEntry*a,size_t n,size_t root){
    while(root<n/2){size_t child=root*2+1;if(child+1<n&&xi_cmp(&a[child],&a[child+1])<0)child++;
        if(xi_cmp(&a[root],&a[child])>=0)return;
        xi_swap(a+root,a+child);root=child;}
}
static inline void xi_heap(XiEntry*a,size_t n){
    for(size_t i=n/2;i>0;i--)xi_sift(a,n,i-1);
    for(size_t i=n;i>1;i--){xi_swap(a,a+i-1);xi_sift(a,i-1,0);}
}
static inline void xi_intro(XiEntry*a,size_t n,unsigned depth){
    while(n>20){
        if(!depth){xi_heap(a,n);return;}depth--;
        XiEntry pivot=a[n/2];size_t lo=0,i=0,hi=n;
        while(i<hi){int c=xi_cmp(a+i,&pivot);if(c<0){xi_swap(a+lo,a+i);lo++;i++;}else if(c>0){hi--;xi_swap(a+i,a+hi);}else i++;}
        if(lo<n-hi){xi_intro(a,lo,depth);a+=hi;n-=hi;}else{xi_intro(a+hi,n-hi,depth);n=lo;}
    }xi_insertion(a,n);
}
static inline void xi_hybrid(XiEntry*a,size_t n){
    size_t i=1;while(i<n&&xi_cmp(a+i-1,a+i)<=0)i++;if(i==n||!n)return;
    unsigned depth=0;for(size_t z=n;z>1;z/=2)depth+=2;
    xi_intro(a,n,depth);
}
#endif
