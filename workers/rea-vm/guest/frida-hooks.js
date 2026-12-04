// Governed Code M11 Frida hooks (guest image, /opt/governedcode/frida/hooks.js).
// frida-inject spawns the sample with this script; each hooked library call
// is printed as one line "GOVERNED_CODE_EVT {json}" (governedcode-guest reads stdout).
// Only C library entry points are hooked: statically linked programs and
// programs that make system calls directly are covered by strace.
'use strict';

const t0 = Date.now();

function emit(e) {
  e.t_ms = Date.now() - t0;
  e.pid = Process.id;
  console.log('GOVERNED_CODE_EVT ' + JSON.stringify(e));
}

function str(p) {
  try {
    return p.isNull() ? '' : (p.readUtf8String() || '').slice(0, 4096);
  } catch (_) {
    return '';
  }
}

const ERRNO = { 1: 'EPERM', 2: 'ENOENT', 13: 'EACCES', 17: 'EEXIST', 20: 'ENOTDIR', 21: 'EISDIR', 30: 'EROFS', 97: 'EAFNOSUPPORT',
  101: 'ENETUNREACH', 110: 'ETIMEDOUT', 111: 'ECONNREFUSED', 113: 'EHOSTUNREACH' };

function errnoName(n) {
  return ERRNO[n] || 'E' + n;
}

// done finishes an event in onLeave: the return value and, on failure,
// the errno of the call.
function done(ctx, ret, failed) {
  ctx.e.ret = String(ret);
  if (failed) ctx.e.errno = errnoName(ctx.errno);
  emit(ctx.e);
}

// sockaddr → {family, addr}
function sockaddr(p) {
  try {
    const fam = p.readU16();
    if (fam === 2) {
      const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
      const ip = [4, 5, 6, 7].map((i) => p.add(i).readU8()).join('.');
      return { family: 'AF_INET', addr: ip + ':' + port };
    }
    if (fam === 10) {
      const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
      const parts = [];
      for (let i = 0; i < 16; i += 2) parts.push(((p.add(8 + i).readU8() << 8) | p.add(9 + i).readU8()).toString(16));
      return { family: 'AF_INET6', addr: '[' + parts.join(':') + ']:' + port };
    }
    if (fam === 1) return { family: 'AF_UNIX', path: str(p.add(2)) };
    return { family: 'AF_' + fam };
  } catch (_) {
    return {};
  }
}

const O_FLAGS = [[0x1, 'O_WRONLY'], [0x2, 'O_RDWR'], [0x40, 'O_CREAT'], [0x200, 'O_TRUNC'], [0x400, 'O_APPEND']];

function oflags(v) {
  const out = [];
  if ((v & 3) === 0) out.push('O_RDONLY');
  for (const [bit, name] of O_FLAGS) if (v & bit) out.push(name);
  return out.join('|');
}

// Aliases (open and open64 are one function in glibc) are hooked once.
const hooked = new Set();

function hook(name, spec) {
  const p = Module.findGlobalExportByName(name);
  if (p === null || hooked.has(p.toString())) return;
  hooked.add(p.toString());
  Interceptor.attach(p, spec);
}

function pathHook(name, pathArg, flagsArg) {
  hook(name, {
    onEnter(args) {
      this.e = { name, path: str(args[pathArg]) };
      if (flagsArg !== undefined) this.e.flags = oflags(args[flagsArg].toInt32());
      if (name === 'creat') this.e.flags = 'O_WRONLY|O_CREAT|O_TRUNC';
    },
    onLeave(ret) {
      done(this, ret.toInt32(), ret.toInt32() < 0);
    },
  });
}

pathHook('open', 0, 1);
pathHook('open64', 0, 1);
pathHook('openat', 1, 2);
pathHook('openat64', 1, 2);
pathHook('creat', 0);
pathHook('unlink', 0);
pathHook('rename', 0);
pathHook('mkdir', 0);
pathHook('chmod', 0);
pathHook('execve', 0);
pathHook('execv', 0);
pathHook('execvp', 0);
pathHook('mount', 1);
pathHook('chroot', 0);

hook('fopen', {
  onEnter(args) {
    const mode = str(args[1]);
    this.e = { name: 'fopen', path: str(args[0]), flags: /[wa+]/.test(mode) ? 'O_WRONLY|O_CREAT' : 'O_RDONLY', args: 'mode=' + mode };
  },
  onLeave(ret) {
    done(this, ret.isNull() ? -1 : 0, ret.isNull());
  },
});

for (const name of ['connect', 'bind']) {
  hook(name, {
    onEnter(args) {
      this.e = Object.assign({ name }, sockaddr(args[1]));
    },
    onLeave(ret) {
      done(this, ret.toInt32(), ret.toInt32() < 0);
    },
  });
}

hook('getaddrinfo', {
  onEnter(args) {
    this.e = { name: 'getaddrinfo', args: 'node=' + str(args[0]) + ' service=' + str(args[1]) };
  },
  onLeave(ret) {
    done(this, ret.toInt32(), ret.toInt32() < 0);
  },
});

for (const name of ['setuid', 'setgid', 'seteuid', 'setegid', 'setreuid', 'setresuid', 'setresgid']) {
  hook(name, {
    onEnter(args) {
      this.e = { name, flags: String(args[0].toInt32()) };
    },
    onLeave(ret) {
      done(this, ret.toInt32(), ret.toInt32() < 0);
    },
  });
}

// ptrace(PTRACE_TRACEME) would make frida-inject the sample's tracer and
// leave the sample stopped at its next signal: the call is answered with
// -1 as under a debugger (strace's pass sees the real call), and recorded.
(function () {
  const p = Module.findGlobalExportByName('ptrace');
  if (p === null) return;
  hooked.add(p.toString());
  const orig = new NativeFunction(p, 'long', ['int', 'int', 'pointer', 'pointer']);
  Interceptor.replace(p, new NativeCallback(function (req, pid, addr, data) {
    if (req === 0) {
      emit({ name: 'ptrace', flags: 'PTRACE_TRACEME', ret: '-1', errno: 'EPERM' });
      return -1;
    }
    const r = orig(req, pid, addr, data);
    emit({ name: 'ptrace', flags: 'PTRACE_' + req, ret: String(r) });
    return r;
  }, 'long', ['int', 'int', 'pointer', 'pointer']));
})();

hook('prctl', {
  onEnter(args) {
    const opt = args[0].toInt32();
    const names = { 4: 'PR_SET_DUMPABLE', 15: 'PR_SET_NAME', 38: 'PR_SET_NO_NEW_PRIVS' };
    this.e = { name: 'prctl', flags: names[opt] || 'PR_' + opt };
  },
  onLeave(ret) {
    done(this, ret.toInt32(), ret.toInt32() < 0);
  },
});

for (const name of ['dlopen', 'system', 'popen']) {
  hook(name, {
    onEnter(args) {
      this.e = { name, path: name === 'dlopen' ? str(args[0]) : '', args: name === 'dlopen' ? '' : str(args[0]).slice(0, 300) };
    },
    onLeave(ret) {
      this.e.ret = name === 'system' ? String(ret.toInt32()) : ret.isNull() ? '-1' : '0';
      emit(this.e);
    },
  });
}
