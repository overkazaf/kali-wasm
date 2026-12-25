#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::panic::PanicInfo;

// Plaintext: "FLAG{x86_n4t1v3_r1ng0_k3rn3l_2026}" ^ 0x33
static ENC_SERIAL: [u8; 34] = [
    b'F' ^ 0x33, b'L' ^ 0x33, b'A' ^ 0x33, b'G' ^ 0x33, b'{' ^ 0x33,
    b'x' ^ 0x33, b'8' ^ 0x33, b'6' ^ 0x33, b'_' ^ 0x33,
    b'n' ^ 0x33, b'4' ^ 0x33, b't' ^ 0x33, b'1' ^ 0x33, b'v' ^ 0x33, b'3' ^ 0x33, b'_' ^ 0x33,
    b'r' ^ 0x33, b'1' ^ 0x33, b'n' ^ 0x33, b'g' ^ 0x33, b'0' ^ 0x33, b'_' ^ 0x33,
    b'k' ^ 0x33, b'3' ^ 0x33, b'r' ^ 0x33, b'n' ^ 0x33, b'3' ^ 0x33, b'l' ^ 0x33, b'_' ^ 0x33,
    b'2' ^ 0x33, b'0' ^ 0x33, b'2' ^ 0x33, b'6' ^ 0x33, b'}' ^ 0x33,
];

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
pub extern "C" fn check_xor_flag(ptr: *const u8, len: usize) -> i32 {
    if len != ENC_SERIAL.len() {
        return 0;
    }
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < ENC_SERIAL.len() {
        let b = unsafe { *ptr.add(i) };
        diff |= (b ^ 0x33) ^ ENC_SERIAL[i];
        i += 1;
    }
    if diff == 0 { 1 } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn crackme_entry(stack: *const usize) -> ! {
    sys_write(1, b"=== KaliWasm Native i686 CrackMe (ELF32 Ring-3) ===\n");
    let argc = *stack;
    if argc < 2 {
        sys_write(1, b"Usage: ./crackme_x86.elf <FLAG>\n");
        sys_exit(1);
    }
    let argv1 = *stack.add(2) as *const u8;
    let len = cstr_len(argv1);
    if check_xor_flag(argv1, len) == 1 {
        sys_write(1, b"[+] VALID NATIVE x86 SERIAL! Ring-0 Linux 6.8 verified.\n");
        sys_exit(0);
    } else {
        sys_write(1, b"[-] Invalid serial. Disassemble check_xor_flag in KaliRE!\n");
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
        "call crackme_entry",
    );
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(99)
}
