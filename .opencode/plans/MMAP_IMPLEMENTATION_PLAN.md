# mmap Trapdoor Implementation Plan

## Executive Summary

Replace the current unreliable stack injection (`sp - 1024`) with a robust mmap-based memory injection system that provides complete stack independence and Android compatibility.

## Current State Analysis

### Problems with Current Implementation
- Fixed 1024-byte offset ignores architecture-specific red zones
- Stack depth variations cause injection failures in tight conditions
- No safety verification of target addresses
- Single strategy with no fallback capabilities
- Android hardened allocator conflicts

## Core Strategy: mmap Trapdoor

### Principle
- Intercept process at syscall entry (ptrace guarantees precise stop point)
- Save complete register state
- Inject mmap syscall to allocate dedicated safe memory region
- Use allocated region for all future memory injections in that process
- Clear cache on successful execve (address space reset)

### Architecture Considerations

#### x86_64 vs AArch64
- **x86_64**: RIP points after syscall instruction (2 bytes: 0x0f 0x05), rewind 2 bytes
- **AArch64**: PC points after SVC instruction (4 bytes: 0xd4000001), rewind 4 bytes
- **Both**: 128-byte red zones, but we bypass them entirely with mmap
- **Instruction width detection**: Use architecture-specific constants for rewinding

## Implementation Architecture

### 1. Core Data Structures

```rust
#[derive(Debug, Clone)]
pub struct MmapBuffer {
    pub address: u64,
    pub size: usize,
}

impl MmapBuffer {
    pub fn new(address: u64, size: usize) -> Self {
        Self { address, size }
    }
    
    pub fn can_accommodate(&self, required_size: usize) -> bool {
        self.size >= required_size
    }
}

#[derive(Debug)]
pub enum InjectionError {
    MmapFailed(i64),
    InsufficientAllocationSize(usize),
    RegisterAccessFailed,
    SingleStepFailed,
    ArchitectureNotSupported,
}

// Updated ProcessContext
pub struct ProcessContext {
    // ... existing fields
    pub scratch_area: Option<MmapBuffer>,
    // REMOVED: mmap_injection_failed, injection_initialized
}
```

### 2. Memory Sizing Strategy

#### Dynamic Allocation with Power-of-2 Rounding
```rust
fn calculate_dynamic_size(required_size: usize) -> usize {
    // Double required size
    let doubled = required_size * 2;
    
    // Round up to nearest power of 2 >= 1024
    let mut rounded_up = 1024; // Minimum 1KB
    while rounded_up < doubled {
        rounded_up *= 2;
    }
    
    // Cap at 64KB maximum
    std::cmp::min(rounded_up, 64 * 1024) // 65536 bytes max
}

// Examples:
// 512 bytes   → 1024 (minimum 1KB)
// 2049 bytes  → 4096 (next power of 2)
// 5000 bytes  → 8192 (next power of 2)
// 40000 bytes → 65536 (max limit reached)
```

### 3. Core Injection Flow

#### ensure_scratch_page() Function
```rust
fn ensure_scratch_page(&mut self, ctx: &mut ProcessContext, pid: Pid, required_size: usize) -> Result<u64, InjectionError> {
    // Check against maximum limit first
    if required_size > 64 * 1024 {
        error!("Requested allocation size ({} bytes) exceeds maximum limit (65536 bytes)", required_size);
        return Err(InjectionError::InsufficientAllocationSize(required_size));
    }
    
    // Return existing if large enough
    if let Some(ref scratch_area) = ctx.scratch_area {
        if scratch_area.can_accommodate(required_size) {
            debug!("Reusing existing scratch page: 0x{:x} ({} bytes)", scratch_area.address, scratch_area.size);
            return Ok(scratch_area.address);
        }
    }
    
    // Calculate new size
    let new_size = calculate_dynamic_size(required_size);
    debug!("Allocating new scratch page: {} bytes (required: {})", new_size, required_size);
    
    // PROPERLY cleanup old allocation
    if let Some(old_area) = ctx.scratch_area.take() {
        debug!("Cleaning up old scratch page: 0x{:x} ({} bytes)", old_area.address, old_area.size);
        self.inject_and_execute_munmap(pid, old_area.address, old_area.size)?;
    }
    
    // Allocate new buffer
    let mmap_buffer = self.inject_and_execute_mmap(pid, new_size)?;
    ctx.scratch_area = Some(mmap_buffer);
    
    info!("New scratch page allocated: 0x{:x} ({} bytes)", mmap_buffer.address, mmap_buffer.size);
    Ok(mmap_buffer.address)
}
```

### 4. mmap Injection Implementation

#### Register Management Interface
```rust
trait RegisterSet {
    fn get_syscall_number(&self) -> u64;
    fn set_syscall_number(&mut self, nr: u64);
    fn get_syscall_args(&self) -> [u64; 6];
    fn set_syscall_args(&mut self, args: [u64; 6]);
    fn get_return_value(&self) -> u64;
    fn set_return_value(&mut self, val: u64);
    fn get_instruction_pointer(&self) -> u64;
    fn set_instruction_pointer(&mut self, pc: u64);
    fn get_stack_pointer(&self) -> u64;
}
```

#### Core Injection Sequence
```rust
fn inject_and_execute_mmap(&mut self, ctx: &mut ProcessContext, pid: Pid, size: usize) -> Result<MmapBuffer, InjectionError> {
    // 1. Save current register state completely
    let original_regs = self.adapter.get_all_regs(pid)?;
    debug!("Saved original register state for PID {}", pid);
    
    // 2. Setup mmap parameters
    let mmap_params = MmapParams {
        addr: 0,                                    // NULL
        length: size,
        prot: libc::PROT_READ | libc::PROT_WRITE,
        flags: libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        fd: -1,
        offset: 0,
    };
    
    // 3. Configure registers for mmap syscall
    let mmap_regs = self.setup_mmap_registers(&original_regs, mmap_params);
    self.adapter.set_all_regs(pid, mmap_regs)?;
    
    // 4. Execute mmap and stop at syscall exit
    debug!("Executing mmap injection for PID {}", pid);
    ptrace::syscall(pid, None)?;
    waitpid(pid, None)?;
    
    // 5. Harvest result
    let exit_regs = self.adapter.get_all_regs(pid)?;
    let mmap_addr = exit_regs.get_return_value();
    
    // 6. Validate mmap success or abort
    if mmap_addr == 0 || mmap_addr == (!0 as u64) {
        log_mmap_failure(mmap_addr as i64, pid, size, &original_regs);
        return Err(InjectionError::MmapFailed(mmap_addr as i64));
    }
    
    // 7. Rewind to original syscall instruction
    self.rewind_to_original_syscall(pid, &original_regs)?;
    
    // 8. Restore original registers (except for upcoming modifications)
    self.adapter.set_all_regs(pid, original_regs)?;
    
    // 9. Get actual allocated size (may be larger due to page alignment)
    let actual_size = self.get_mapping_size(pid, mmap_addr)?;
    
    Ok(MmapBuffer::new(mmap_addr, actual_size))
}
```

### 5. Process Lifecycle Management

#### execve Cache Clearing
```rust
// In handle_syscall_exit() for SYS_EXECVE
if sys_nr == SYS_EXECVE {
    if let Ok(ret_val) = self.adapter.get_return_value(pid) {
        if ret_val == 0 { // Successful execve
            if let Some(ref scratch_area) = ctx.scratch_area {
                debug!("PID {}: execve success, clearing scratch cache (was 0x{:x})", pid, scratch_area.address);
            }
            ctx.scratch_area = None; // Clear cache
        }
    }
}
```

#### Process Tree Handling
```rust
// In handle_syscall_entry() for SYS_FORK/SYS_CLONE
if sys_nr == SYS_FORK || sys_nr == SYS_CLONE {
    // Child processes will perform their own allocation on first syscall
    // Do not inherit parent's scratch_area
    debug!("Fork/clone detected, child PID will allocate its own scratch page");
}
```

### 6. Integration Points

#### Replace Current Stack Injection
```rust
// OLD in handle_path_virtualization():
let new_addr = sp - 1024;
ctx.sp_backup = Some(sp);
self.adapter.set_sp(pid, new_addr)?;
self.adapter.poke_bytes(pid, new_addr, &bytes)?;

// NEW:
let scratch_addr = self.ensure_scratch_page(ctx, pid, bytes.len() + 1)?; // +1 for null terminator
self.adapter.poke_bytes(pid, scratch_addr, &bytes)?;
self.adapter.set_arg(pid, arg_idx, scratch_addr)?;
```

#### execve Argument Rewriting
```rust
// In handle_execve():
let path_bytes = res.path.to_string_lossy().into_owned().into_bytes();
let path_addr = self.ensure_scratch_page(ctx, pid, path_bytes.len() + 1)?;
let loader_bytes = guest_loader.as_bytes();
let loader_addr = self.ensure_scratch_page(ctx, pid, loader_bytes.len() + 1)?;

// Write both to scratch area
self.adapter.poke_bytes(pid, path_addr, &path_bytes)?;
self.adapter.poke_bytes(pid, loader_addr, &loader_bytes)?;
```

### 7. Architecture-Specific Implementation

#### x86_64 Register Manipulation
```rust
impl RegisterSet for X86_64Regs {
    fn get_syscall_number(&self) -> u64 { self.orig_rax }
    fn set_syscall_number(&mut self, nr: u64) { self.orig_rax = nr }
    
    fn get_syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }
    
    // ... other implementations
}

fn rewind_to_original_syscall(&self, pid: Pid, original_regs: &X86_64Regs) -> Result<(), InjectionError> {
    // Rewind RIP by 2 bytes (syscall instruction width)
    let new_rip = original_regs.rip - 2;
    self.adapter.set_instruction_pointer(pid, new_rip)?;
    Ok(())
}
```

#### AArch64 Register Manipulation
```rust
impl RegisterSet for AArch64Regs {
    fn get_syscall_number(&self) -> u64 { self.regs[8] }
    fn set_syscall_number(&mut self, nr: u64) { self.regs[8] = nr }
    
    fn get_syscall_args(&self) -> [u64; 6] {
        [self.regs[0], self.regs[1], self.regs[2], self.regs[3], self.regs[4], self.regs[5]]
    }
    
    // ... other implementations
}

fn rewind_to_original_syscall(&self, pid: Pid, original_regs: &AArch64Regs) -> Result<(), InjectionError> {
    // Rewind PC by 4 bytes (SVC instruction width)
    let new_pc = original_regs.pc - 4;
    self.adapter.set_instruction_pointer(pid, new_pc)?;
    Ok(())
}
```

### 8. Error Handling & Debugging

#### Detailed Failure Logging
```rust
fn log_mmap_failure(errno: i64, pid: Pid, attempted_size: usize, regs: &dyn RegisterSet) {
    debug!("=== CRITICAL MMAP INJECTION FAILURE ===");
    debug!("PID: {}", pid);
    debug!("Attempted Size: {} bytes (0x{:x} bytes)", attempted_size, attempted_size);
    debug!("Errno: {} ({})", errno, errno_to_string(errno));
    debug!("Register State at Failure:");
    debug!("  Syscall Number: 0x{:x}", regs.get_syscall_number());
    debug!("  Instruction Pointer: 0x{:x}", regs.get_instruction_pointer());
    debug!("  Stack Pointer: 0x{:x}", regs.get_stack_pointer());
    debug!("=======================================");
    error!("Memory injection failed - Mirage cannot continue. This may indicate incompatible Android version or security restrictions.");
}

fn errno_to_string(errno: i64) -> String {
    match errno {
        -12 => "ENOMEM".to_string(),
        -1 => "EPERM".to_string(),
        -22 => "EINVAL".to_string(),
        -11 => "EAGAIN".to_string(),
        _ => format!("UNKNOWN_{}", errno),
    }
}
```

### 9. Memory Cleanup Strategy

#### Proper munmap Implementation
```rust
fn inject_and_execute_munmap(&mut self, pid: Pid, addr: u64, size: usize) -> Result<(), InjectionError> {
    debug!("munmap: 0x{:x} ({} bytes)", addr, size);
    
    // Save current state
    let original_regs = self.adapter.get_all_regs(pid)?;
    
    // Setup munmap call
    let munmap_regs = self.setup_munmap_registers(&original_regs, addr, size);
    self.adapter.set_all_regs(pid, munmap_regs)?;
    
    // Execute munmap
    ptrace::syscall(pid, None)?;
    waitpid(pid, None)?;
    
    // Check result
    let exit_regs = self.adapter.get_all_regs(pid);
    let result = exit_regs.get_return_value();
    
    if result != 0 {
        warn!("munmap failed with errno: {}", result);
    }
    
    // Restore original registers
    self.adapter.set_all_regs(pid, original_regs)?;
    Ok(())
}
```

## Implementation Phases

### Phase 1: Infrastructure (Week 1)
1. Add MmapBuffer struct to ProcessContext
2. Implement RegisterSet trait for both architectures
3. Add mmap-related constants to adapter.rs
4. Implement calculate_dynamic_size() function

### Phase 2: Core Injection (Week 2)
1. Implement inject_and_execute_mmap() with register save/restore
2. Implement inject_and_execute_munmap() for proper cleanup
3. Implement architecture-specific rewinding logic
4. Add comprehensive error handling and logging

### Phase 3: Integration (Week 3)
1. Replace stack injection calls in handle_path_virtualization()
2. Update handle_execve() to use scratch page
3. Implement execve cache clearing logic
4. Add process tree management for fork/clone

### Phase 4: Testing & Refinement (Week 4)
1. Unit tests for sizing calculations and MmapBuffer
2. Integration tests with real process injection
3. Cross-architecture validation
4. Performance benchmarking vs current implementation

## Expected Benefits

1. **Complete Stack Independence**: No red zone or guard page conflicts
2. **Android Compatibility**: Raw mmap syscall bypasses hardened allocators
3. **Dynamic Sizing**: Handles any legitimate path length efficiently
4. **Proper Resource Management**: Cleanup prevents memory bloat
5. **Architecture Agnostic**: Works consistently on x86_64 and AArch64
6. **Graceful Degradation**: Clear error messages and proper abort conditions

## Risk Mitigation

1. ** mmap Failure Abort**: If mmap cannot succeed, Mirage aborts with clear diagnostic
2. **Memory Limit Enforcement**: 64KB max prevents excessive allocation
3. **Thread Safety**: Per-process allocations prevent race conditions
4. **Detailed Debugging**: Comprehensive logging for troubleshooting
5. **Backwards Compatibility**: Fallback to current method if mmap consistently fails

This plan provides a complete, production-ready replacement for the current unreliable stack injection system while maintaining full compatibility with existing Mirage architecture.