# LADYBUG

A small toy debugger (or ideally a good debugger) written in rust that may or may not be expanded upon later. 
The goal of this is to be a debugger for linux that can handle multiple threads running at the 
same time. This project was inspired by gamozolabs lemonade debugger. The goal of this
debugger is to be versitile to multiple targets and a standalone debugger with scripting
cababilities. This project should also support remote debugging. Another ideal would be kernel
debugging. If you've read this far, you'll probably notice that a lot of these may not happen.

## DEBUGGER FEATURES

### SUPPORTED COMMANDS
  #### Breakpoints
    - breakpoint
    - hardware assisted breakpoints
    - temporary breakpoint
    - catch
    - watch
    - trace

  #### Memory
    - dump memory
    - search bytes
    - set value
    - disassemble
    - x
    - vmmap (or another version)
    - libs (prints linked libraries)
    - decompile (support r2, binja, ghidra, and possibly ida)
    - ropgadget
    - heap stuff
    
    
  
  #### Types

  #### Info
  

  #### 
  - c
  - 

The goals of this project are to have:
  - multiple debugger instances with its own context
  - scripting cababilities through python or C
  - multiple architecture support through qemu
  - record and replay

Probably not going to happen

## BUILDING
