#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/public/samples"
mkdir -p "$OUT_DIR"

TMP_SRC="$(mktemp -d)"
trap 'rm -rf "$TMP_SRC"' EXIT

cat > "$TMP_SRC/vault_auth.c" << 'EOF'
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static const char *VAULT_HOST = "10.13.37.99:31337";
static const char *MASTER_TOKEN = "KALI-VAULT-7F9A-2026";

__attribute__((noinline))
int verify_access_token(const char *candidate) {
    if (!candidate) return 0;
    size_t n = strlen(MASTER_TOKEN);
    if (strlen(candidate) != n) return 0;
    uint32_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(candidate[i] ^ MASTER_TOKEN[i]);
    }
    return diff == 0;
}

int main(int argc, char **argv) {
    printf("[vault_auth] Target endpoint: %s\n", VAULT_HOST);
    if (argc < 2) {
        puts("Usage: ./vault_auth.elf <ACCESS_TOKEN>");
        return 1;
    }
    if (verify_access_token(argv[1])) {
        puts("ACCESS GRANTED — Submit token via: nc 10.13.37.99 31337");
        return 0;
    }
    puts("AUTH FAILED: Invalid vault token.");
    return 2;
}
EOF

cat > "$TMP_SRC/crackme_xor.c" << 'EOF'
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* Plaintext: FLAG{x0r_r3v3rs3_w4sm_2026} ^ 0x5A */
static const uint8_t ENC_FLAG[] = {
    0x1c, 0x16, 0x1b, 0x1d, 0x21, 0x22, 0x6a, 0x28, 0x05,
    0x28, 0x69, 0x2c, 0x69, 0x28, 0x29, 0x69, 0x05, 0x2d,
    0x6e, 0x29, 0x37, 0x05, 0x68, 0x6a, 0x68, 0x6c, 0x27, 0x00
};

__attribute__((noinline))
int check_serial(const char *input) {
    for (size_t i = 0; ENC_FLAG[i] != 0; i++) {
        uint8_t ch = (uint8_t)input[i] ^ 0x5A;
        if (ch != ENC_FLAG[i]) return 0;
    }
    return input[27] == '\0';
}

int main(int argc, char **argv) {
    puts("=== KaliWasm CrackMe v1.0 (XOR-0x5A) ===");
    if (argc > 1 && check_serial(argv[1])) {
        puts("[+] Serial valid! You solved CrackMe #1.");
        return 0;
    }
    puts("[-] Wrong serial. Hint: inspect check_serial() or ENC_FLAG in KaliRE.");
    return 1;
}
EOF

cat > "$TMP_SRC/vuln_stack.c" << 'EOF'
#include <stdio.h>
#include <string.h>

__attribute__((noinline))
void win_shell(void) {
    puts("[!] Ret2Win reached! Spawning privileged shell...");
}

__attribute__((noinline))
void legacy_echo(const char *user_buf) {
    char stack_buf[64];
    strcpy(stack_buf, user_buf);
    printf("Echo: %s\n", stack_buf);
}

int main(int argc, char **argv) {
    puts("Legacy Stack Service (NX disabled, No Canary, No PIE)");
    if (argc > 1) {
        legacy_echo(argv[1]);
    }
    return 0;
}
EOF

gcc -Os -fPIE -pie -fstack-protector-strong -Wl,-z,relro,-z,now \
    -fno-asynchronous-unwind-tables "$TMP_SRC/vault_auth.c" -o "$OUT_DIR/vault_auth.elf"

gcc -Os -fPIE -pie -Wl,-z,relro \
    -fno-asynchronous-unwind-tables "$TMP_SRC/crackme_xor.c" -o "$OUT_DIR/crackme_xor.elf"

gcc -O0 -fno-stack-protector -z execstack -no-pie -Wl,-z,norelro \
    -fno-asynchronous-unwind-tables "$TMP_SRC/vuln_stack.c" -o "$OUT_DIR/vuln_stack.elf"

ls -lh "$OUT_DIR"
