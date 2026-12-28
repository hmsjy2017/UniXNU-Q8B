// SPDX-License-Identifier: BSD-2-Clause-Patent
// Called with interrupts masked, translation off, after the v0.2 checks.
// No SPI reconfiguration, secondary cores, PSCI or persistent writes.
extern U wait_irq(U timeout);
#define WRITE_REG(r,v) __asm__ volatile("msr " #r ", %0\n\tisb" :: "r"((U)(v)) : "memory")
#define MM32(p) (*(volatile W *)(p))
#define TIMER_ID 27U
#define TIMER_BIT (1U<<TIMER_ID)
static int wait_clear(U addr, W mask) {
    for (W i=0;i<1000000;i++) if (!(MM32(addr)&mask)) return 1;
    return 0;
}
static void timer_test(const Args *a,U hz) {
#ifdef QEMU_VIRT
    const U dist=0x08000000, frames=0x080a0000;
    if (REG(midr_el1)==0x410fd4b0 || hz==19200000) {
        SAY(9,BAD,"STOP  QEMU build only"); return;
    }
#else
    const U dist=0x17a00000, frames=0x17a60000;
    if(REG(midr_el1)!=0x410fd4b0 || REG(mpidr_el1)!=0x81000000) {
        SAY(9,BAD,"STOP  CPU differs from Q8B000.TXT"); return;
    }
#endif
    SAY(9,WARN,"09   Checking GICv3 distributor and CPU0...");
    W arch=(MM32(dist+0xffe8)>>4)&15;
    if (arch!=3 && arch!=4) {
        line(a,9,BAD,"FAIL 09   GICD PIDR2 arch  0x",arch,2); return;
    }
    U rd=0;
    for(U addr=frames;addr<frames+0x100000;addr+=0x20000) {
        U typer=*(volatile U *)(addr+8);
        if (!(typer>>32)) { rd=addr; break; }
        if (typer&16) break;
    }
    if(!rd){SAY(9,BAD,"FAIL 09   No GICR for CPU0");return;}
    line(a,9,OK,"09   CPU0 GICR          0x",rd,12);
    SAY(10,WARN,"10   Waking GICR and checking ICC...");
    MM32(rd+0x14)&=~2u;
    if(!wait_clear(rd+0x14,4)){SAY(10,BAD,"FAIL 10   GICR asleep");return;}
    WRITE_REG(icc_sre_el1, REG(icc_sre_el1)|1);
    if(!(REG(icc_sre_el1)&1)){SAY(10,BAD,"FAIL 10   ICC_SRE");return;}
    WRITE_REG(cntv_ctl_el0,0);
    WRITE_REG(icc_ctlr_el1,REG(icc_ctlr_el1)&~2ULL);
    WRITE_REG(icc_pmr_el1,0x70);
    U sgi=rd+0x10000;
    MM32(sgi+0x180)=TIMER_BIT;
    BARRIER();
    if(!wait_clear(rd,8)){SAY(10,BAD,"FAIL 10   GICR busy");return;}
    MM32(sgi+0x80)|=TIMER_BIT;
    MM32(sgi+0xd00)&=~TIMER_BIT;
    MM32(sgi+0x280)=TIMER_BIT;
    *(volatile B *)(sgi+0x400+TIMER_ID)=0x60;
    MM32(sgi+0x100)=TIMER_BIT;
    BARRIER();
    W ctl=MM32(dist);
    if(!(ctl&16) && (ctl&3)){
        line(a,10,BAD,"STOP 10   Legacy GICD_CTLR  0x",ctl,8);return;
    }
    MM32(dist)=ctl|0x12;
    BARRIER();
    if(!wait_clear(dist,1u<<31) || !wait_clear(rd,8) || !(MM32(sgi+0x100)&TIMER_BIT)){
        SAY(10,BAD,"FAIL 10   GIC enable");return;
    }
    WRITE_REG(icc_igrpen1_el1,1);
    SAY(10,OK,"10   GICv3  +  PPI 27 configured          OK");
    SAY(11,WARN,"11   Waiting for EL1 IRQ...");
    WRITE_REG(cntv_tval_el0,hz/100);
    WRITE_REG(cntv_ctl_el0,1);
    U hit=wait_irq(hz/4);
    U state=REG(cntv_ctl_el0);
    W pending=(W)REG(icc_hppir1_el1)&0xffffff;
    W id=1023;
    if(hit && pending==TIMER_ID) id=(W)REG(icc_iar1_el1)&0xffffff;
    WRITE_REG(cntv_ctl_el0,0);
    BARRIER();
    if(id<1020) WRITE_REG(icc_eoir1_el1,id);
    MM32(sgi+0x180)=TIMER_BIT;
    BARRIER();
    if(!hit || id!=TIMER_ID || !(state&4)){
        line(a,11,BAD,hit?"FAIL 11   IRQ pending ID  0x":"FAIL 11   Timeout pending 0x",pending,6);
        line(a,12,WARN,"CNTV_CTL / IAR          0x",(state<<24)|id,8);return;
    }
    SAY(11,OK,"11   CNTV  +  IRQ vector  +  INTID 27     OK");
#ifdef QEMU_VIRT
    SAY(12,OK,"VIRT PASS   QEMU timer IRQ only");
#else
    SAY(12,OK,"Q8B IRQ PASS   CPU0 timer interrupt");
#endif
}
