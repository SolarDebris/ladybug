#!/usr/bin/env python3
"""tools/xfz/gen3.py SEED OUT: a random multi-block Thumb-2 program under a
periodic SysTick interrupt, for tools/irqfz_check.py. (The proofreader's
generator from round 17, adopted as gen2.py was.)

A random chain of 3-7 short blocks (ALU, loads and stores, IT blocks,
conditional branches forward, the odd SVC) loops 30k-90k times while SysTick
fires every 25-120 cycles into a handler that folds the stacked frame into
r8. Because the loop is hot and the period fixed, the interrupt keeps landing
at the same few block boundaries -- the case where a superblock trace can be
joined across an exception entry. The run ends at `bkpt 1`; its --state-hash
must not depend on the optimiser or on traces.

Writes OUT.s, OUT.o and OUT.elf; needs llvm-mc and ld.lld.
"""
import random, sys, subprocess, os
seed=int(sys.argv[1]); out=sys.argv[2]; R=random.Random(seed)
L=["r0","r1","r2","r3","r4","r5"]
def r(): return R.choice(L)
def op():
    k=R.randrange(14)
    a,b,c=r(),r(),r()
    if k==0: return f"adds {a}, {b}, {c}"
    if k==1: return f"subs {a}, {b}, #{R.randrange(8)}"
    if k==2: return f"eors {a}, {b}"
    if k==3: return f"ands {a}, {b}"
    if k==4: return f"lsls {a}, {b}, #{R.randrange(32)}"
    if k==5: return f"movs {a}, #{R.randrange(256)}"
    if k==6: return f"cmp {a}, {b}"
    if k==7: return f"add.w {a}, {b}, {c}, ror #{R.randrange(1,31)}"
    if k==8: return f"ldr {a}, [r7, #{4*R.randrange(16)}]"
    if k==9: return f"str {a}, [r7, #{4*R.randrange(16)}]"
    if k==10: return f"adcs {a}, {b}"
    if k==11: return f"ite {R.choice(['eq','ne','cs','mi','ge'])}\n  mov{ '' } {a}, {b}\n  mov {a}, {c}".replace("ite eq\n  mov ","ite eq\n  moveq ").replace("ite ne\n  mov ","ite ne\n  movne ").replace("ite cs\n  mov ","ite cs\n  movcs ").replace("ite mi\n  mov ","ite mi\n  movmi ").replace("ite ge\n  mov ","ite ge\n  movge ")
    if k==12: return "svc 0" if R.random()<0.3 else f"rors {a}, {b}"
    return f"sbcs {a}, {b}"
def fix_ite(s):
    # make second mov the else-condition
    inv={'eq':'ne','ne':'eq','cs':'cc','mi':'pl','ge':'lt'}
    if s.startswith("ite "):
        c=s.split()[1]; lines=s.split("\n")
        lines[2]=lines[2].replace("mov ","mov"+inv[c]+" ",1)
        return "\n".join(lines)
    return s
K=R.randrange(3,8)
body=[]
for i in range(K):
    body.append(f"blk{i}:")
    if R.random()<0.5: body.append(f"  {R.choice(['cmp','movs'])} {r()}, #{R.randrange(8)}" if True else "")
    for _ in range(R.randrange(1,6)): body.append("  "+fix_ite(op()))
    t=R.randrange(i+1,K+1); tn=f"blk{t}" if t<K else "tail"
    if R.random()<0.5: body.append(f"  b{R.choice(['eq','ne','cs','cc','mi','pl','ge','lt'])} {tn}")
    nx=f"blk{i+1}" if i+1<K else "tail"
    body.append(f"  b {nx}")
reload=R.randrange(25,120)
src=f""".syntax unified
.thumb
.section .vectors,"a"
.word 0x20008000
.word reset
.rept 9
.word 0
.endr
.word hnd
.rept 3
.word 0
.endr
.word hnd
.text
.thumb_func
reset:
  ldr r7, =0x20000000
  movs r8, #0
  ldr r3, =0xe000e010
  ldr r1, ={reload}
  str r1, [r3, #4]
  movs r1, #0
  str r1, [r3, #8]
  movs r1, #7
  str r1, [r3]
  movs r0, #{R.randrange(256)}
  movs r1, #{R.randrange(256)}
  movs r2, #{R.randrange(256)}
  movs r3, #{R.randrange(256)}
  movs r4, #{R.randrange(256)}
  movs r5, #{R.randrange(256)}
  ldr r6, ={R.randrange(30000,90000)}
  b blk0
""" + "\n".join(body) + """
tail:
  subs r6, #1
  bne blk0
  bkpt 1
.thumb_func
hnd:
  ldr r0, [sp, #28]
  eor r8, r0, r8, ror #7
  ldr r0, [sp, #0]
  add r8, r8, r0
  ldr r0, [sp, #4]
  eor r8, r8, r0, ror #3
  ldr r0, [sp, #24]
  add r8, r8, r0, ror #11
  bx lr
.ltorg
"""
open(out+".s","w").write(src)
subprocess.run(["llvm-mc","-triple","thumbv7m-none-eabi","-mattr=+thumb2","-filetype=obj",out+".s","-o",out+".o"],check=True)
subprocess.run(["ld.lld","-T",os.path.join(os.path.dirname(os.path.abspath(__file__)),"link.ld"),out+".o","-o",out+".elf"],check=True,stderr=subprocess.DEVNULL)
