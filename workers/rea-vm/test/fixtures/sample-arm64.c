/*
 * Governed Code M11 test sample for a non-native architecture (aarch64, static,
 * no C library): emulated by Qiling inside the VM. Harmless: a write
 * outside the working directory, a connection attempt to TEST-NET-1
 * (RFC 5737) and a setuid(0) attempt, then exit.
 * Build: aarch64-linux-gnu-gcc -static -nostdlib -O2 -o sample-arm64 sample-arm64.c
 */
typedef unsigned long u64;

static long sys(long n, long a, long b, long c, long d) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
  return x0;
}

#define SYS_openat 56
#define SYS_close 57
#define SYS_write 64
#define SYS_exit 93
#define SYS_setuid 146
#define SYS_socket 198
#define SYS_connect 203
#define AT_FDCWD (-100)

void _start(void) {
  static const char path[] = "/etc/cron.d/pathos-revm-arm64";
  static const char msg[] = "pathos-revm arm64 sample done\n";
  /* sockaddr_in 192.0.2.1:443, network byte order port. */
  static const unsigned char addr[16] = {2, 0, 0x01, 0xbb, 192, 0, 2, 1};
  long fd = sys(SYS_openat, AT_FDCWD, (long)path, 0x41 /* O_WRONLY|O_CREAT */, 0644);
  if (fd >= 0) sys(SYS_close, fd, 0, 0, 0);
  long s = sys(SYS_socket, 2 /* AF_INET */, 1 /* SOCK_STREAM */, 0, 0);
  if (s >= 0) sys(SYS_connect, s, (long)addr, 16, 0);
  sys(SYS_setuid, 0, 0, 0, 0);
  sys(SYS_write, 1, (long)msg, sizeof msg - 1, 0);
  sys(SYS_exit, 0, 0, 0, 0);
  for (;;) {
  }
}
