#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::panic::PanicInfo;

static EXPECTED_TOKEN: &[u8] = b"KALI-VAULT-7F9A-2026";

#[inline(never)]
fn sys_write(fd: i32, buf: &[u8]) {
    unsafe {
        let mut _ret: i32;
        asm!(
            "int 0x80",
            inlateout("eax") 4i32 => _ret,
            in("ebx") fd,
            in("ecx") buf.as_ptr(),
            in("edx") buf.len(),
            options(nostack)
        );
    }
}

#[inline(never)]
fn sys_exit(code: i32) -> ! {
    unsafe {
        asm!(
            "int 0x80",
            in("eax") 1i32,
            in("ebx") code,
            options(noreturn)
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn strlen(ptr: *const u8) -> usize {
    let mut n = 0usize;
    while core::ptr::read_volatile(ptr.add(n)) != 0 {
        n += 1;
    }
    n
}

#[inline(always)]
unsafe fn cstr_len(ptr: *const u8) -> usize {
    strlen(ptr)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn verify_vault_token(ptr: *const u8, len: usize) -> i32 {
    if len != EXPECTED_TOKEN.len() {
        return 0;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < EXPECTED_TOKEN.len() {
        let b = unsafe { *ptr.add(i) };
        diff |= b ^ EXPECTED_TOKEN[i];
        i += 1;
    }
    if diff == 0 { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn vault_entry(stack: *const usize) -> ! {
    sys_write(1, b"[vault_auth_x86] Native i686 ELF32 Verifier -> 10.13.37.99:31337\n");
    let argc = *stack;
    if argc < 2 {
        sys_write(1, b"Usage: ./vault_auth_x86.elf <ACCESS_TOKEN>\n");
        sys_exit(1);
    }
    let argv1 = *stack.add(2) as *const u8;
    let len = cstr_len(argv1);
    if verify_vault_token(argv1, len) == 1 {
        sys_write(1, b"[+] TOKEN VERIFIED! Run: echo KALI-VAULT-7F9A-2026 | nc 10.13.37.99 31337\n");
        sys_exit(0);
    } else {
        sys_write(1, b"[-] Invalid token.\n");
        sys_exit(2);
    }
}

#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        "mov eax, esp",
        "and esp, -16",
        "sub esp, 12",
        "push eax",
        "call vault_entry",
    );
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(99)
}
