// SPDX-License-Identifier: BSD-2-Clause-Patent
// Freestanding, boot core only. Nothing is written to storage.
#include <stdint.h>
#include <stddef.h>
#include "DiagFont.h"
typedef uint64_t U;
typedef uint32_t W;
typedef uint8_t B;
typedef struct {
    W version, pad;
    U virt, phys, size, top, fb, display, pitch, width, height, depth;
    U machine, tree;
    W length;
    char cmd[1024];
} Args;
_Static_assert(offsetof(Args, tree)==0x60 && offsetof(Args,cmd)==0x6c, "boot_args");
extern U pac_check(U);
extern U page_check(U,U);
static const U glyphs[] = GLYPH_FONT
#define REG(r) ({ U val; __asm__ volatile ("mrs %0, " #r : "=r"(val)); val; })
#define BARRIER() __asm__ volatile ("dsb sy" ::: "memory")
#define TEXT 0xffe7effa
#define OK 0xff52e8aa
#define WARN 0xffffcf66
#define BAD 0xffff7979
#define BG 0xff0b172a

static int video(const Args *a) {
    return a->display && a->fb && !(a->fb&3) && a->depth==32 &&
           a->width>=640 && a->width<=8192 && a->height>=480 && a->height<=4320 &&
           a->pitch>=4*a->width && a->pitch<=65536 && !(a->pitch&3) &&
           a->fb < UINT64_MAX-a->pitch*a->height;
}
static void rect(const Args *a,W x,W y,W w,W h,W c) {
    if (x+w>a->width || y+h>a->height) return;
    for(W i=0;i<h;i++){
        volatile W *p=(volatile W *)(a->fb+(y+i)*a->pitch);
        for(W j=x;j<x+w;j++) p[j]=c;
    }
}
static void line(const Args *a, W row, W color, const char *s, U number, W digits) {
    W zoom=a->width/340;
    if (zoom>a->height/254) zoom=a->height/254;
    if (!zoom) zoom=1;
    W x=6*zoom, y=(6+row*16)*zoom;
    rect(a,0,y,a->width,14*zoom,BG);
    while (*s || digits) {
        B ch;
        if (*s) ch=*s++;
        else ch="0123456789ABCDEF"[(number>>(4*--digits))&15];
        if (ch<32 || ch>126) continue;
        U g=glyphs[ch-32];
        for(W i=0;i<12;i++){
            W bits=((i<6)?(g>>32):((W)g))>>(5*(i%6));
            for(W j=0;j<5;j++) if(bits&(1u<<j))
                rect(a,x+j*zoom,y+i*zoom,zoom,zoom,color);
        }
        x+=6*zoom;
    }
    BARRIER();
}
#define SAY(row,c,s) line(a,row,c,s,0,0)
void show_fault(const Args *a, U esr, U pc) {
    if (!video(a)) return;
    line(a,11,BAD,"TRAP  ESR  0x",esr,8);
    line(a,12,BAD,"IMAGE PC   0x",pc,16);
    SAY(13,WARN,"Take a photo. Power off to exit.");
}

// ADT property data is only 4-byte aligned. Keep all reads naturally aligned.
static U pair(const W *p) { return (U)p[0] | ((U)p[1]<<32); }
static int eq(const B *p, W n, const char *s) {
    for(W i=0;i<n;i++){
        if (p[i]!=(B)s[i]) return 0;
        if (!p[i]) return 1;
    }
    return 0;
}
enum Node { OTHER, ROOT, CHOSEN, CPUS, CPU0, IO, INTC };
typedef struct { const W *p, *end; const Args *a; U io; W flags, ncpu; } Parser;
static int node(Parser *t, enum Node parent, W depth) {
    if (depth>16 || t->end-t->p<2) return 0;
    W props=*t->p++, children=*t->p++;
    enum Node n=OTHER;
    for(W i=0;i<props;i++){
        if (t->end-t->p<9) return 0;
        const B *key=(const B*)t->p;
        W len=t->p[8];
        t->p+=9;
        if (len>(U)(t->end-t->p)*4) return 0;
        const W *v=t->p;
        t->p+=(len+3)/4;
#define KEY(k) eq(key,32,k)
#define VAL(k) eq((const B*)v,len,k)
        if(i==0){
            if (!KEY("name")) return 0;
            if (!depth && VAL("device-tree")) n=ROOT;
            if (parent==ROOT && VAL("chosen")) n=CHOSEN;
            if (parent==ROOT && VAL("cpus")) {n=CPUS; t->ncpu+=children;}
            if (parent==CPUS && VAL("cpu0")) n=CPU0;
            if (parent==ROOT && VAL("arm-io")) n=IO;
            if (parent==IO && VAL("intc")) n=INTC;
        } else if(n==CHOSEN && len==8) {
            if (KEY("dram-base") && pair(v)==t->a->phys) t->flags|=1;
            if (KEY("dram-size") && pair(v)==t->a->size) t->flags|=2;
        } else if(n==CPU0 && len==4) {
            if(KEY("reg") && *v==0) t->flags|=4;
            if(KEY("timebase-frequency") && *v==19200000) t->flags|=8;
        } else if(n==IO && KEY("ranges") && len==24 && !pair(v)) {
            t->io=pair(v+2);
        } else if(n==INTC && KEY("reg") && len==32 &&
                  pair(v)+t->io==0x17a00000 && pair(v+2)==0x10000 &&
                  pair(v+4)+t->io==0x17a60000 && pair(v+6)==0x100000) {
            t->flags|=16;
        } else if(n==ROOT && KEY("model") && VAL("Mac17,11")) t->flags|=32;
    }
    for(W i=0;i<children;i++) if(!node(t,n,depth+1)) return 0;
    return 1;
}
static int adt(const Args *a) {
    U off=a->tree-a->virt;
    if(off>=a->size || (off&3) || a->length>a->size-off || a->length>0x100000 ||
       (a->length&3) || a->phys+off+a->length>a->top) return 0;
    const W *p=(const W *)(a->phys+off);
    Parser t={p,p+a->length/4,a,0,0,0};
    return node(&t,OTHER,0) && t.p==t.end && t.flags==63 && t.ncpu==1;
}
static int pages(U base) {
    // L2/L3 tables, test page and stack all belong to the Mach-O segment.
    volatile U *l2=(volatile U*)(base+0x8000), *l3=(volatile U*)(base+0xc000);
    for(W i=0;i<2048;i++){l2[i]=0; l3[i]=0;}
    l2[base>>25]=(U)l3 | 3;
    for(W i=0;i<8;i++){
        // Normal NC, inner-shareable, AF. First two pages RO+X, rest RW+XN.
        U attrs=0x703 | (i<2 ? 0x80 : 3ULL<<53);
        l3[i]=(base+((U)i<<14)) | attrs;
    }
    l3[128]=l3[4];
    volatile U *marker=(volatile U*)(base+0x10000);
    *marker=0x5138422d31364bULL;
    BARRIER();
    return page_check((U)l2,base+(128<<14))==*marker;
}
#ifdef Q8B_IRQ
#include "irq.h"
#define TEST_ARG "q8b-test-v3"
#else
#define TEST_ARG "q8b-test-v2"
#endif
void check(const Args *a, U base) {
    if(!video(a)) return;
    rect(a,0,0,a->width,a->height,BG);
#ifdef Q8B_IRQ
    SAY(0,OK,"Q8B  /  UniXNU  v0.3    |    TIMER IRQ");
    SAY(14,TEXT,"Diagnostic only. XNU has not started.");
#else
    SAY(0,OK,"Q8B  /  UniXNU  v0.2    |    EL1 HANDOFF");
#endif
    SAY(1,TEXT,"01   ExitBootServices  +  Mach-O entry    OK");
    SAY(13,WARN,"Take a photo. Power off to exit.");
    if(REG(CurrentEL)!=4 || (REG(sctlr_el1)&5) || a->version!=0x20002 ||
       a->phys!=base || (base&0x1ffffff) || base>=1ULL<<36 ||
       a->size!=1ULL<<30 || a->top<=base || a->top>base+a->size ||
       !eq((const B*)a->cmd,1024,TEST_ARG)){
        SAY(2,BAD,"FAIL 02   boot_args / EL1"); return;
    }
    line(a,2,TEXT,"02   1 GiB window at    0x",base,12);
    if(!adt(a)){SAY(3,BAD,"FAIL 03   ADT / DRAM / CPU / GIC data"); return;}
    SAY(3,OK,"03   ADT  +  DRAM  +  CPU0  +  GIC data  OK");
    U midr=REG(midr_el1), hz=REG(cntfrq_el0);
    U start=REG(cntvct_el0);
    line(a,4,TEXT,"04   MIDR               0x",midr,8);
    line(a,5,TEXT,"05   Counter Hz (hex)   0x",hz,8);
    if(!hz || REG(cntvct_el0)<=start){SAY(6,BAD,"FAIL 06   counter"); return;}
    U gran=(REG(id_aa64mmfr0_el1)>>20)&15;
    SAY(6,WARN,"06   Testing 16 KiB translation...");
    if((gran!=1 && gran!=2) || !pages(base)){SAY(6,BAD,"FAIL 06   16 KiB mapping"); return;}
    SAY(6,OK,"06   16 KiB mapping  +  alias read        OK");
    SAY(7,WARN,"07   Testing PACIA / AUTIA...");
    if(!(REG(id_aa64isar1_el1)&0xff0) || !pac_check(base)){
        SAY(7,BAD,"FAIL 07   EL1 instruction PAC"); return;
    }
    SAY(7,OK,"07   PACIA / AUTIA on boot CPU            OK");
    line(a,8,TEXT,"08   Framebuffer        0x",a->fb,12);
#ifndef QEMU_VIRT
    if ((midr&0xff0ffff0)!=0x410fd4b0 || hz!=19200000 ||
        (REG(mpidr_el1)&0xff00ffffffULL)!=0){
        SAY(10,WARN,"LAB PASS   CPU or clock differs from Q8B"); return;
    }
    if (a->width!=1920 || a->height!=1080 || a->pitch!=7680 || a->fb!=0xc6200000){
        SAY(10,WARN,"CHECK GOP   Mode differs from Q8B000.TXT"); return;
    }
#endif
#ifdef Q8B_IRQ
    timer_test(a,hz);
#else
    SAY(10,OK,"Q8B PASS   Single-core handoff complete");
    SAY(11,TEXT,"Diagnostic only. XNU has not started.");
#endif
}
