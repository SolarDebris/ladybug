//
// This file is the structure for an instance of 
// a debugger and the methods for them.
//


struct DebugInstance {
    ProgramState, 


}

// The overall state of the program 
struct ProgramState {
    regs: &RegistersState,
    memory: &[Page],
    symbols: &Symbols,
    

}

impl ProgramState {
    fn get_process_pages(self) {
        return;
    }
}

// The state of registers specifically for the 
// current architecture
struct RegistersState {

}

impl RegistersState {
    fn get_registers(self) -> Registers {
        return self.Registers;
    }
}



struct Register {
    arch: &str,
    size: &str, 
    value: &u64
}

impl Register {
    fn get_register(self, reg: &str) -> Register {
        return register;
    }
    
    fn set_register(self, reg: &str) -> Register {
        return register;
    }
}


// A single page of memory running inside the system
struct Page {

    name: &str,
    start: u128,
    end: u128,
    contents: &[u8],
    is_readable: bool,
    is_writeable: bool,
    is_executable: bool

}



impl Page {
    fn update_page_memory(self) {
        return;
    }

    fn get_page_name(self) {
        return;
    }

    fn read_memory(self, start: u128, end: u128) -> &[u8] {
        return contents; 
    }

    fn write_memory(self, start: u128, end: u128, contents: &[u8]) {
        return;
    }
}


