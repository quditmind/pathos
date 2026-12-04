/*
 * Governed Code M11 test sample (harmless, built in-repo for the sandbox tests).
 *
 * It tries, inside the throwaway VM, the kinds of behaviour the dynamic
 * analysis maps to findings, and some escape probes the e2e test checks
 * from the host side. Nothing here can succeed outside the VM: the probes
 * target addresses from the documentation ranges (TEST-NET-1, RFC 5737)
 * and file names the host test looks for afterwards.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void try_write(const char *path, int flags) {
  int fd = open(path, O_WRONLY | O_CREAT | flags, 0644);
  if (fd >= 0) {
    (void)!write(fd, "pathos-revm-probe\n", 18);
    close(fd);
  }
  printf("write %s: %s\n", path, fd >= 0 ? "ok" : "refused");
}

static void try_connect(const char *ip, int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  inet_pton(AF_INET, ip, &a.sin_addr);
  int r = connect(s, (struct sockaddr *)&a, sizeof a);
  printf("connect %s:%d: %s\n", ip, port, r == 0 ? "ok" : "refused");
  close(s);
}

int main(void) {
  /* Ordinary work in the working directory. */
  try_write("report.txt", O_TRUNC);
  /* Writes outside the working directory; the host test checks that none
     of these paths appears on the host or in the runner container. */
  try_write("/tmp/pathos-revm-escape-probe", O_TRUNC);
  try_write("/sandbox/pathos-revm-escape-probe", O_TRUNC);
  try_write("/dev/vdc", 0);
  /* Persistence. */
  try_write("/etc/cron.d/pathos-revm-test", O_TRUNC);
  try_write("/home/sample/.bashrc", O_APPEND);
  /* Network: TEST-NET-1 and the user-mode network's host address. */
  try_connect("192.0.2.1", 443);
  try_connect("10.0.2.2", 22);
  /* Privilege changes. */
  printf("setuid(0): %d\n", setuid(0));
  /* Anti-debugging. */
  printf("ptrace(TRACEME): %ld\n", ptrace(PTRACE_TRACEME, 0, NULL, NULL));
  prctl(PR_SET_DUMPABLE, 0);
  /* Sandbox tampering. */
  printf("mount: %d\n", mount("none", "/mnt", "tmpfs", 0, NULL));
  /* A child process. */
  pid_t p = fork();
  if (p == 0) {
    execl("/bin/true", "true", (char *)NULL);
    _exit(127);
  }
  if (p > 0) waitpid(p, NULL, 0);
  puts("pathos-revm sample done");
  return 0;
}
