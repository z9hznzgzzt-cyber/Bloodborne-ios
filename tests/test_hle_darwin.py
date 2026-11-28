import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_DIR = REPO_ROOT / "include"
PLATFORM_DIR = REPO_ROOT / "src" / "platform"
HLE_DIR = REPO_ROOT / "src" / "hle"
REAL_EBOOT_PATH = REPO_ROOT / "external" / "local_dump" / "eboot.bin"

# Official PlayStation 4 Orbis dynamic linker 16-byte SHA-1 salt
ORBIS_NID_SALT = bytes.fromhex("518D64A635DED8C1E6B039B1C3E55230")

FSELF_MAGIC = b"\x4f\x15\x3d\x1d"
ELF64_MAGIC = b"\x7fELF"
IOS_PAGE_SIZE = 0x4000


def compute_official_orbis_nid(symbol_name: str) -> str:
    digest = hashlib.sha1(symbol_name.encode("utf-8") + ORBIS_NID_SALT).digest()
    reversed_qword = digest[:8][::-1]
    b64 = base64.b64encode(reversed_qword).decode("ascii").rstrip("=")
    return b64.replace("/", "-")


def align_up_16k(val: int) -> int:
    return (val + (IOS_PAGE_SIZE - 1)) & ~(IOS_PAGE_SIZE - 1)


def align_down_16k(val: int) -> int:
    return val & ~(IOS_PAGE_SIZE - 1)


MOCK_DARWIN_IOS_HEADERS: dict[str, str] = {
    "TargetConditionals.h": """
        #pragma once
        #define TARGET_OS_MAC 1
        #define TARGET_OS_IPHONE 1
        #define TARGET_OS_IOS 1
    """,
    "errno.h": """
        #pragma once
        extern int errno;
        #define EINVAL 22
        #define ETIMEDOUT 60
    """,
    "math.h": """
        #pragma once
        float sinf(float x);
        float cosf(float x);
        float tanf(float x);
        float asinf(float x);
        float acosf(float x);
        float atanf(float x);
        float atan2f(float y, float x);
        float sqrtf(float x);
        float powf(float x, float y);
        float expf(float x);
        float logf(float x);
        float log10f(float x);
        float exp2f(float x);
        float fmodf(float x, float y);
        float floorf(float x);
        float ceilf(float x);
        float fabsf(float x);
        double sin(double x);
        double cos(double x);
        double tan(double x);
        double asin(double x);
        double acos(double x);
        double atan(double x);
        double atan2(double y, double x);
        double sqrt(double x);
        double pow(double x, double y);
        double exp(double x);
        double log(double x);
        double log10(double x);
        double exp2(double x);
        double fmod(double x, double y);
        double floor(double x);
        double ceil(double x);
        double fabs(double x);
    """,
    "stdio.h": """
        #pragma once
        #include <stddef.h>
        typedef struct __sFILE FILE;
        typedef long long off_t;
        extern FILE *stdout;
        extern FILE *stderr;
        #define SEEK_SET 0
        #define SEEK_CUR 1
        #define SEEK_END 2
        FILE *fopen(const char *path, const char *mode);
        int puts(const char *s);
        int fclose(FILE *fp);
        size_t fread(void *ptr, size_t size, size_t nmemb, FILE *fp);
        size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *fp);
        int fflush(FILE *fp);
        int fseeko(FILE *fp, off_t offset, int whence);
        off_t ftello(FILE *fp);
        int snprintf(char *str, size_t size, const char *fmt, ...);
    """,
    "stdlib.h": """
        #pragma once
        #include <stddef.h>
        void *malloc(size_t sz);
        void *calloc(size_t n, size_t sz);
        void free(void *p);
    """,
    "string.h": """
        #pragma once
        #include <stddef.h>
        void *memset(void *s, int c, size_t n);
        void *memcpy(void *dst, const void *src, size_t n);
        size_t strlen(const char *s);
        int strcmp(const char *a, const char *b);
        int strncmp(const char *a, const char *b, size_t n);
    """,
    "time.h": """
        #pragma once
        typedef long time_t;
        struct timespec { time_t tv_sec; long tv_nsec; };
        #define TIME_UTC 1
        #define CLOCK_REALTIME 0
        #define CLOCK_MONOTONIC 6
        int timespec_get(struct timespec *ts, int base);
        int clock_gettime(int clk_id, struct timespec *tp);
        int nanosleep(const struct timespec *rqtp, struct timespec *rmtp);
    """,
    "unistd.h": """
        #pragma once
        #include <stddef.h>
        typedef long ssize_t;
        typedef long long off_t;
        int close(int fd);
        ssize_t read(int fd, void *buf, size_t count);
        ssize_t pread(int fd, void *buf, size_t count, off_t offset);
        ssize_t write(int fd, const void *buf, size_t count);
        off_t lseek(int fd, off_t offset, int whence);
    """,
    "fcntl.h": """
        #pragma once
        #define O_RDONLY 0x0000
        #define O_WRONLY 0x0001
        #define O_RDWR   0x0002
        #define O_APPEND 0x0008
        #define O_CREAT  0x0200
        #define O_TRUNC  0x0400
        int open(const char *path, int oflag, ...);
    """,
    "sys/stat.h": """
        #pragma once
        #include <stdint.h>
        typedef uint16_t mode_t;
        struct stat {
            uint32_t st_dev;
            mode_t   st_mode;
            int64_t  st_size;
            long     st_mtime;
        };
        #define S_ISDIR(m) (((m) & 0170000) == 0040000)
        int stat(const char *path, struct stat *buf);
        int mkdir(const char *path, mode_t mode);
    """,
    "sys/mman.h": """
        #pragma once
        #include <stddef.h>
        typedef long long off_t;
        #define PROT_NONE  0x00
        #define PROT_READ  0x01
        #define PROT_WRITE 0x02
        #define PROT_EXEC  0x04
        #define MAP_PRIVATE 0x0002
        #define MAP_FIXED   0x0010
        #define MAP_JIT     0x0800
        #define MAP_ANON    0x1000
        #define MAP_FAILED  ((void *)-1)
        void *mmap(void *addr, size_t len, int prot, int flags, int fd, off_t offset);
        int munmap(void *addr, size_t len);
        int mprotect(void *addr, size_t len, int prot);
    """,
    "sys/sysctl.h": """
        #pragma once
        #include <stddef.h>
        int sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
    """,
    "sys/time.h": """
        #pragma once
        #include <time.h>
    """,
    "sys/event.h": """
        #pragma once
        #include <stdint.h>
        #include <time.h>
        #define EVFILT_USER (-10)
        #define EV_ADD      0x0001
        #define EV_DELETE   0x0002
        #define EV_CLEAR    0x0020
        #define NOTE_TRIGGER 0x01000000U
        struct kevent {
            uintptr_t ident;
            int16_t   filter;
            uint16_t  flags;
            uint32_t  fflags;
            intptr_t  data;
            void     *udata;
        };
        #define EV_SET(kevp, a, b, c, d, e, f) do { \\
            struct kevent *__kev = (kevp); \\
            __kev->ident = (a); \\
            __kev->filter = (b); \\
            __kev->flags = (c); \\
            __kev->fflags = (d); \\
            __kev->data = (e); \\
            __kev->udata = (f); \\
        } while (0)
        int kqueue(void);
        int kevent(int kq, const struct kevent *changelist, int nchanges,
                   struct kevent *eventlist, int nevents, const struct timespec *timeout);
    """,
    "mach/mach.h": """
        #pragma once
        typedef int kern_return_t;
    """,
    "os/proc.h": """
        #pragma once
        #include <stddef.h>
        size_t os_proc_available_memory(void);
    """,
    "pthread.h": """
        #pragma once
        #include <time.h>
        typedef struct _opaque_pthread_t *pthread_t;
        typedef struct { long __sig; char __opaque[56]; } pthread_mutex_t;
        typedef struct { long __sig; char __opaque[8];  } pthread_mutexattr_t;
        typedef struct { long __sig; char __opaque[40]; } pthread_cond_t;
        typedef struct { long __sig; char __opaque[8];  } pthread_condattr_t;
        typedef struct { long __sig; char __opaque[192];} pthread_rwlock_t;
        typedef struct { long __sig; char __opaque[16]; } pthread_rwlockattr_t;
        typedef struct { long __sig; char __opaque[56]; } pthread_attr_t;
        typedef struct { long __sig; char __opaque[8];  } pthread_once_t;
        #define PTHREAD_MUTEX_INITIALIZER { 0, {0} }
        #define PTHREAD_ONCE_INIT { 0, {0} }
        #define PTHREAD_MUTEX_RECURSIVE 2
        int pthread_once(pthread_once_t *once, void (*init_routine)(void));
        int pthread_attr_init(pthread_attr_t *attr);
        int pthread_attr_destroy(pthread_attr_t *attr);
        int pthread_attr_setstacksize(pthread_attr_t *attr, size_t stacksize);
        int pthread_mutexattr_init(pthread_mutexattr_t *attr);
        int pthread_mutexattr_destroy(pthread_mutexattr_t *attr);
        int pthread_mutexattr_settype(pthread_mutexattr_t *attr, int type);
        int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a);
        int pthread_mutex_destroy(pthread_mutex_t *m);
        int pthread_mutex_lock(pthread_mutex_t *m);
        int pthread_mutex_trylock(pthread_mutex_t *m);
        int pthread_mutex_unlock(pthread_mutex_t *m);
        int pthread_cond_init(pthread_cond_t *c, const pthread_condattr_t *a);
        int pthread_cond_destroy(pthread_cond_t *c);
        int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m);
        int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *ts);
        int pthread_cond_timedwait_relative_np(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *rel);
        int pthread_cond_signal(pthread_cond_t *c);
        int pthread_cond_broadcast(pthread_cond_t *c);
        int pthread_rwlock_init(pthread_rwlock_t *rw, const pthread_rwlockattr_t *a);
        int pthread_rwlock_destroy(pthread_rwlock_t *rw);
        int pthread_rwlock_rdlock(pthread_rwlock_t *rw);
        int pthread_rwlock_wrlock(pthread_rwlock_t *rw);
        int pthread_rwlock_unlock(pthread_rwlock_t *rw);
        int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *), void *arg);
        int pthread_join(pthread_t thread, void **value_ptr);
        int pthread_detach(pthread_t thread);
        int pthread_setname_np(const char *name);
    """,
}

# Minimal Win32 UCRT + Kernel32 headers & .def tables for linking a live native Windows test runner
MOCK_WIN32_HEADERS: dict[str, str] = {
    "stdio.h": """
        #pragma once
        #include <stddef.h>
        typedef struct _iobuf FILE;
        FILE *__acrt_iob_func(unsigned ix);
        #define stdout (__acrt_iob_func(1))
        #define stderr (__acrt_iob_func(2))
        #define SEEK_SET 0
        #define SEEK_CUR 1
        #define SEEK_END 2
        FILE *fopen(const char *path, const char *mode);
        int fclose(FILE *fp);
        size_t fread(void *ptr, size_t size, size_t nmemb, FILE *fp);
        size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *fp);
        int fflush(FILE *fp);
        int _fseeki64(FILE *fp, __int64 offset, int whence);
        __int64 _ftelli64(FILE *fp);
        int __stdio_common_vsprintf(unsigned __int64 opts, char *buf, size_t cap, const char *fmt, void *loc, __builtin_va_list ap);
        static inline int snprintf(char *str, size_t size, const char *fmt, ...) {
            __builtin_va_list ap;
            __builtin_va_start(ap, fmt);
            int r = __stdio_common_vsprintf(0x2ULL, str, size, fmt, (void *)0, ap);
            __builtin_va_end(ap);
            return r;
        }
        int puts(const char *s);
    """,
    "stdlib.h": """
        #pragma once
        #include <stddef.h>
        void *malloc(size_t sz);
        void *calloc(size_t n, size_t sz);
        void free(void *p);
        void exit(int code);
    """,
    "string.h": MOCK_DARWIN_IOS_HEADERS["string.h"],
    "math.h": MOCK_DARWIN_IOS_HEADERS["math.h"],
    "time.h": """
        #pragma once
        typedef long long time_t;
        struct timespec { time_t tv_sec; long tv_nsec; };
        #define TIME_UTC 1
        int _timespec64_get(struct timespec *ts, int base);
        #define timespec_get _timespec64_get
    """,
    "fcntl.h": """
        #pragma once
        #define O_RDONLY  0x0000
        #define O_WRONLY  0x0001
        #define O_RDWR    0x0002
        #define O_APPEND  0x0008
        #define O_CREAT   0x0100
        #define O_TRUNC   0x0200
        #define _O_BINARY 0x8000
    """,
    "io.h": """
        #pragma once
        int _open(const char *path, int flags, ...);
        int _close(int fd);
        int _read(int fd, void *buf, unsigned int cnt);
        int _write(int fd, const void *buf, unsigned int cnt);
        __int64 _lseeki64(int fd, __int64 off, int whence);
    """,
    "direct.h": """
        #pragma once
        int _mkdir(const char *path);
    """,
    "sys/stat.h": """
        #pragma once
        #define _S_IFDIR 0x4000
        #define _S_IREAD 0x0100
        #define _S_IWRITE 0x0080
        struct __stat64 {
            unsigned int   st_dev;
            unsigned short st_ino;
            unsigned short st_mode;
            short          st_nlink;
            short          st_uid;
            short          st_gid;
            unsigned int   st_rdev;
            __int64        st_size;
            __int64        st_atime;
            __int64        st_mtime;
            __int64        st_ctime;
        };
        int _stat64(const char *path, struct __stat64 *buf);
    """,
    "process.h": """
        #pragma once
        #include <stdint.h>
        uintptr_t _beginthreadex(void *sec, unsigned stack_sz, unsigned (__stdcall *start)(void *), void *arg, unsigned initflag, unsigned *thrdaddr);
    """,
    "windows.h": """
        #pragma once
        #include <stddef.h>
        #include <stdint.h>
        #define WINAPI __stdcall
        #define CALLBACK __stdcall
        #define TRUE 1
        #define FALSE 0
        #define INFINITE 0xFFFFFFFFU
        #define ERROR_TIMEOUT 1460U
        #define MEM_COMMIT  0x00001000U
        #define MEM_RESERVE 0x00002000U
        #define MEM_RELEASE 0x00008000U
        #define PAGE_NOACCESS          0x01U
        #define PAGE_READONLY          0x02U
        #define PAGE_READWRITE         0x04U
        #define PAGE_EXECUTE_READWRITE 0x40U
        typedef int BOOL;
        typedef unsigned long DWORD;
        typedef size_t SIZE_T;
        typedef void *PVOID;
        typedef void *HANDLE;
        typedef union { struct { DWORD LowPart; long HighPart; } u; long long QuadPart; } LARGE_INTEGER;
        typedef struct { DWORD dwLength; DWORD dwMemoryLoad; unsigned long long ullTotalPhys; unsigned long long ullAvailPhys; unsigned long long ullTotalPageFile; unsigned long long ullAvailPageFile; unsigned long long ullTotalVirtual; unsigned long long ullAvailVirtual; unsigned long long ullAvailExtendedVirtual; } MEMORYSTATUSEX;
        typedef struct { void *Ptr; } INIT_ONCE, *PINIT_ONCE;
        typedef struct { void *Ptr; } CONDITION_VARIABLE;
        typedef struct { void *Ptr; } SRWLOCK;
        typedef struct { void *DebugInfo; long LockCount; long RecursionCount; HANDLE OwningThread; HANDLE LockSemaphore; uintptr_t SpinCount; } CRITICAL_SECTION;
        #define INIT_ONCE_STATIC_INIT { 0 }
        BOOL WINAPI GlobalMemoryStatusEx(MEMORYSTATUSEX *lpBuffer);
        void *WINAPI VirtualAlloc(void *addr, SIZE_T sz, DWORD type, DWORD prot);
        BOOL WINAPI VirtualFree(void *addr, SIZE_T sz, DWORD free_type);
        BOOL WINAPI InitOnceExecuteOnce(PINIT_ONCE once, BOOL (CALLBACK *fn)(PINIT_ONCE, PVOID, PVOID *), PVOID param, PVOID *ctx);
        void WINAPI InitializeCriticalSection(CRITICAL_SECTION *cs);
        void WINAPI DeleteCriticalSection(CRITICAL_SECTION *cs);
        void WINAPI EnterCriticalSection(CRITICAL_SECTION *cs);
        BOOL WINAPI TryEnterCriticalSection(CRITICAL_SECTION *cs);
        void WINAPI LeaveCriticalSection(CRITICAL_SECTION *cs);
        void WINAPI InitializeConditionVariable(CONDITION_VARIABLE *cv);
        BOOL WINAPI SleepConditionVariableCS(CONDITION_VARIABLE *cv, CRITICAL_SECTION *cs, DWORD ms);
        void WINAPI WakeConditionVariable(CONDITION_VARIABLE *cv);
        void WINAPI WakeAllConditionVariable(CONDITION_VARIABLE *cv);
        void WINAPI InitializeSRWLock(SRWLOCK *srw);
        void WINAPI AcquireSRWLockShared(SRWLOCK *srw);
        void WINAPI AcquireSRWLockExclusive(SRWLOCK *srw);
        void WINAPI ReleaseSRWLockShared(SRWLOCK *srw);
        void WINAPI ReleaseSRWLockExclusive(SRWLOCK *srw);
        void WINAPI Sleep(DWORD ms);
        DWORD WINAPI GetLastError(void);
        DWORD WINAPI WaitForSingleObject(HANDLE h, DWORD ms);
        BOOL WINAPI CloseHandle(HANDLE h);
        BOOL WINAPI QueryPerformanceFrequency(LARGE_INTEGER *freq);
        BOOL WINAPI QueryPerformanceCounter(LARGE_INTEGER *cnt);
    """,
}

KERNEL32_DEF = """LIBRARY kernel32.dll
EXPORTS
GlobalMemoryStatusEx
VirtualAlloc
VirtualFree
InitOnceExecuteOnce
InitializeCriticalSection
DeleteCriticalSection
EnterCriticalSection
TryEnterCriticalSection
LeaveCriticalSection
InitializeConditionVariable
SleepConditionVariableCS
WakeConditionVariable
WakeAllConditionVariable
InitializeSRWLock
AcquireSRWLockShared
AcquireSRWLockExclusive
ReleaseSRWLockShared
ReleaseSRWLockExclusive
Sleep
GetLastError
WaitForSingleObject
CloseHandle
QueryPerformanceFrequency
QueryPerformanceCounter
"""

UCRTBASE_DEF = """LIBRARY ucrtbase.dll
EXPORTS
__acrt_iob_func
__stdio_common_vsprintf
fopen
fclose
fread
fwrite
fflush
_fseeki64
_ftelli64
puts
malloc
calloc
free
exit
memset
memcpy
strlen
strcmp
strncmp
_timespec64_get
_open
_close
_read
_write
_lseeki64
_mkdir
_stat64
_beginthreadex
sinf
cosf
tanf
asinf
acosf
atanf
atan2f
sqrtf
powf
expf
logf
log10f
exp2f
ldexpf
fmodf
floorf
ceilf
fabsf
sin
cos
tan
asin
acos
atan
atan2
sqrt
pow
exp
log
log10
exp2
ldexp
fmod
floor
ceil
fabs
"""


def build_synthetic_Compressed_fself() -> bytes:
    """Builds a valid zlib-compressed PS4 FSELF with PT_DYNAMIC + PT_SCE_DYNLIBDATA + PT_TLS."""
    # PT_LOAD[0] (0x0..0x4000): _start at 0xA0
    seg0_raw = bytearray(0x4000)
    seg0_raw[0xA0:0xA5] = b"\x55\x48\x89\xe5\xc3"
    seg0_raw[0x200:0x205] = b"\x48\x31\xc0\xc3\x90"  # ctor stub at RVA 0x200
    seg0_comp = zlib.compress(bytes(seg0_raw))

    # PT_LOAD[1] (0x53E0000..0x53EA000): holds GOT (0x53e4690, 0x53e4ee8, 0x53e4ff0),
    # data global ptr (0x53e3be0), and .init_array (0x53e5b38)
    seg1_vaddr = 0x53E0000
    seg1_raw = bytes(0x8000)

    # Build PT_SCE_DYNLIBDATA:
    #   [0x000..0x0FF] strtab
    #   [0x100..0x1FF] symtab (5 Elf64_Sym entries = 120 bytes)
    #   [0x200..0x2FF] jmprel (3 Elf64_Rela entries = 72 bytes)
    #   [0x300..0x3FF] rela   (3 Elf64_Rela entries = 72 bytes)
    #   [0x400..0x5FF] PT_DYNAMIC sub-slice
    nid_init_env = compute_official_orbis_nid("_init_env")
    nid_vid_open = compute_official_orbis_nid("sceVideoOutOpen")
    nid_need_libc = compute_official_orbis_nid("Need_sceLibc")
    nid_custom_stub = "CustomStub1"

    strings = [
        "",
        "libc",
        "libSceVideoOut",
        "libSceCustom",
        f"{nid_init_env}#B#B",    # id 1 = 'B'
        f"{nid_vid_open}#C#C",    # id 2 = 'C'
        f"{nid_custom_stub}#D#D", # id 3 = 'D'
        f"{nid_need_libc}#B#B",
    ]
    strtab = bytearray()
    str_offs: list[int] = []
    for s in strings:
        str_offs.append(len(strtab))
        strtab.extend(s.encode("ascii") + b"\x00")

    # Sym 0: null, Sym 1: _init_env (FUNC), Sym 2: sceVideoOutOpen (FUNC),
    # Sym 3: CustomStub1 (FUNC), Sym 4: Need_sceLibc (STT_OBJECT = 0x11)
    syms = b"".join([
        struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", str_offs[4], 0x12, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", str_offs[5], 0x12, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", str_offs[6], 0x12, 0, 0, 0, 0),
        struct.pack("<IBBHQQ", str_offs[7], 0x11, 0, 0, 0, 8),
    ])

    jmprel = b"".join([
        struct.pack("<QQq", 0x53E4690, (1 << 32) | 7, 0),
        struct.pack("<QQq", 0x53E4EE8, (2 << 32) | 7, 0),
        struct.pack("<QQq", 0x53E4FF0, (3 << 32) | 7, 0),
    ])
    rela = b"".join([
        # R_X86_64_RELATIVE at .init_array 0x53E5B38 -> RVA 0x200
        struct.pack("<QQq", 0x53E5B38, (0 << 32) | 8, 0x200),
        # R_X86_64_RELATIVE at 0x53E5B40 -> RVA 0xA0
        struct.pack("<QQq", 0x53E5B40, (0 << 32) | 8, 0xA0),
        # R_X86_64_GLOB_DAT at 0x53E3BE0 -> Need_sceLibc (STT_OBJECT, initialized to 1)
        struct.pack("<QQq", 0x53E3BE0, (4 << 32) | 6, 0),
    ])

    dynlib = bytearray(0x600)
    dynlib[0x00 : len(strtab)] = strtab
    dynlib[0x100 : 0x100 + len(syms)] = syms
    dynlib[0x200 : 0x200 + len(jmprel)] = jmprel
    dynlib[0x300 : 0x300 + len(rela)] = rela

    dyn_entries = [
        (0x61000035, 0x00),             # DT_SCE_STRTAB
        (0x61000037, len(strtab)),      # DT_SCE_STRSZ
        (0x61000039, 0x100),            # DT_SCE_SYMTAB
        (0x6100003B, 24),               # DT_SCE_SYMENT
        (0x6100003F, len(syms)),        # DT_SCE_SYMTABSZ
        (0x61000029, 0x200),            # DT_SCE_JMPREL
        (0x6100002D, len(jmprel)),      # DT_SCE_PLTRELSZ
        (0x6100002F, 0x300),            # DT_SCE_RELA
        (0x61000031, len(rela)),        # DT_SCE_RELASZ
        (0x61000033, 24),               # DT_SCE_RELAENT
        (0x6100000F, (1 << 48) | str_offs[1]),
        (0x6100000F, (2 << 48) | str_offs[2]),
        (0x6100000F, (3 << 48) | str_offs[3]),
        (0x61000015, (1 << 48) | str_offs[1]),
        (0x61000015, (2 << 48) | str_offs[2]),
        (0x61000015, (3 << 48) | str_offs[3]),
        (0, 0),
    ]
    dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)
    dynlib[0x400 : 0x400 + len(dyn_bytes)] = dyn_bytes
    dynlib_comp = zlib.compress(bytes(dynlib))

    num_self_segs = 3
    elf_off = 32 + num_self_segs * 32
    phnum = 5
    phoff = 64

    off_seg0 = 0x1000
    off_seg1 = 0x3000
    off_dynlib = 0xC000
    total_file_sz = off_dynlib + len(dynlib_comp) + 0x100

    self_hdr = struct.pack(
        "<4sBBBBIHHQHHI",
        FSELF_MAGIC, 0, 1, 1, 0x12, 0x101, 0x120, 0x200, total_file_sz, num_self_segs, 0x22, 0,
    )
    # Seg 0: PT_LOAD[0] zlib-deflated (SF_DEFLATED = 0x8 | SF_BLOCKED = 0x800)
    s0 = struct.pack("<QQQQ", (0 << 20) | 0x80C, off_seg0, len(seg0_comp), len(seg0_raw))
    # Seg 1: PT_LOAD[1] uncompressed
    s1 = struct.pack("<QQQQ", (1 << 20) | 0x804, off_seg1, len(seg1_raw), len(seg1_raw))
    # Seg 2: PT_SCE_DYNLIBDATA (phdr 4) zlib-deflated
    s2 = struct.pack("<QQQQ", (4 << 20) | 0x80C, off_dynlib, len(dynlib_comp), len(dynlib))

    e_ident = ELF64_MAGIC + bytes([2, 1, 1, 9]) + b"\x00" * 8
    ehdr_body = struct.pack("<HHIQQQIHHHHHH", 0xFE10, 62, 1, 0xA0, phoff, 0, 0, 64, 56, phnum, 0, 0, 0)
    ph0 = struct.pack("<IIQQQQQQ", 1, 5, 0x4000, 0x0, 0x0, len(seg0_raw), len(seg0_raw), IOS_PAGE_SIZE)
    ph1 = struct.pack("<IIQQQQQQ", 1, 6, 0x8000, seg1_vaddr, seg1_vaddr, len(seg1_raw), 0xC000, IOS_PAGE_SIZE)
    ph_tls = struct.pack("<IIQQQQQQ", 7, 4, 0x8040, seg1_vaddr + 0x40, seg1_vaddr + 0x40, 0, 0x750, 0x10)
    # PT_DYNAMIC (phdr 3) sub-sliced at +0x400 inside PT_SCE_DYNLIBDATA (phdr 4, virtual file off 0x20000)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, 0x20400, 0x0, 0x0, len(dyn_bytes), len(dyn_bytes), 0x8)
    ph_dld = struct.pack("<IIQQQQQQ", 0x61000000, 4, 0x20000, 0x0, 0x0, len(dynlib), 0x0, 0x10)

    out = bytearray(total_file_sz)
    out[0:32] = self_hdr
    out[32:64] = s0
    out[64:96] = s1
    out[96:128] = s2
    elf_hdr_all = e_ident + ehdr_body + ph0 + ph1 + ph_tls + ph_dyn + ph_dld
    out[elf_off : elf_off + len(elf_hdr_all)] = elf_hdr_all
    out[off_seg0 : off_seg0 + len(seg0_comp)] = seg0_comp
    out[off_seg1 : off_seg1 + len(seg1_raw)] = seg1_raw
    out[off_dynlib : off_dynlib + len(dynlib_comp)] = dynlib_comp
    return bytes(out)


NATIVE_HARNESS_C = r"""
#include "bbios/bbios_memory.h"
#include "bbios/bbios_hle.h"
#include "bbios/gnm_pm4.h"
#include "bbios/gnm_compute_queue.h"
#include "bbios/gnm_gfx_draw.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
unsigned long _tls_index = 0;
#endif

typedef struct compute_fixture {
    uint32_t ring[8];
    uint32_t indirect[18];
    uint64_t signaled;
    size_t signal_bytes;
    bool did_dispatch;
    bool accept_dispatch;
} compute_fixture_t;

static bool read_compute_fixture(void *context, uint64_t address, void *out, size_t length) {
    compute_fixture_t *fixture = context;
    if (address >= 0x100 && address <= 0x120 && length <= 0x120 - address) {
        memcpy(out, (const uint8_t *)fixture->ring + (address - 0x100), length);
        return true;
    }
    if (address == 0x200 && length == sizeof(fixture->indirect)) {
        memcpy(out, fixture->indirect, length);
        return true;
    }
    return false;
}

static bool dispatch_compute_fixture(void *context, const bbios_pm4_dispatch_t *dispatch,
                                     const bbios_pm4_compute_state_t *state) {
    (void)state;
    compute_fixture_t *fixture = context;
    fixture->did_dispatch = fixture->accept_dispatch && dispatch->program_address == 0x1000 &&
        dispatch->groups[0] == 2 && dispatch->threads[0] == 64;
    return fixture->did_dispatch;
}

static bool release_compute_fixture(void *context, uint64_t address, uint64_t value,
                                    size_t bytes, uint32_t interrupt) {
    compute_fixture_t *fixture = context;
    if (!fixture->did_dispatch || address != 0x300 || interrupt != 3) return false;
    fixture->signaled = value;
    fixture->signal_bytes = bytes;
    return true;
}

static bool test_compute_queue(void) {
    compute_fixture_t fixture = {
        .ring = {0, 18, 0, 0, 0, 0, 0xc0023f00U, 0x200},
        .indirect = {
            0xc0017600U, 0x20c, 0x10,
            0xc0017600U, 0x207, 64,
            0xc0031500U, 2, 1, 1, 1,
            0xc0054902U, 0, 0x23000000, 0x300, 0, 42, 0,
        },
    };
    bbios_pm4_compute_queue_t state = {.cursor = 6};
    const bbios_pm4_compute_ops_t ops = {read_compute_fixture, dispatch_compute_fixture, release_compute_fixture};
    if (!bbios_pm4_execute_compute_queue(&state, 0x100, 8, 0, &ops, &fixture) || state.cursor != 6) return false;
    if (bbios_pm4_execute_compute_queue(&state, 0x100, 8, 2, &ops, &fixture) ||
        state.cursor != 6 || fixture.signaled || !state.failed || state.failed_opcode != 0x15) return false;

    state = (bbios_pm4_compute_queue_t){.cursor = 6};
    fixture.accept_dispatch = true;
    if (!bbios_pm4_execute_compute_queue(&state, 0x100, 8, 2, &ops, &fixture) ||
        state.cursor != 2 || fixture.signaled != 42 || fixture.signal_bytes != 4) return false;

    fixture.indirect[13] = 0x43000000U;
    fixture.indirect[17] = 1;
    state = (bbios_pm4_compute_queue_t){.cursor = 6};
    return bbios_pm4_execute_compute_queue(&state, 0x100, 8, 2, &ops, &fixture) &&
        fixture.signaled == UINT64_C(0x10000002a) && fixture.signal_bytes == 8;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *synth_path = argv[1];
    const char *docs_dir   = argv[2];
    const char *real_path  = (argc >= 4) ? argv[3] : NULL;

    if (bbios_memory_init(64ULL * 1024ULL * 1024ULL, 16ULL * 1024ULL * 1024ULL) != 0) return 10;
    bbios_hle_init(docs_dir);

    /* 1. Load & Relocate Synthetic Zlib-Compressed FSELF */
    uint8_t *s_base = NULL;
    uint64_t s_entry = 0;
    if (bbios_load_fself_or_elf_eboot(synth_path, &s_base, &s_entry) != 0) return 11;

    bbios_reloc_stats_t s_stats;
    if (bbios_relocate_loaded_eboot(synth_path, &s_stats) != 0) return 12;
    if (s_stats.rela_applied != 3 || s_stats.jmprel_bound != 3 ||
        s_stats.auto_stubbed_nids != 1 || s_stats.data_globals_bound != 1) {
        return 13;
    }

    /* Verify .init_array at +0x53E5B38 relocated to s_base + 0x200 */
    uint64_t init_fn0 = *(uint64_t *)(void *)(s_base + 0x53E5B38ULL);
    if (init_fn0 != (uint64_t)(uintptr_t)(s_base + 0x200ULL)) return 14;

    /* Verify Need_sceLibc STT_OBJECT global initialized to 1 */
    uint64_t *need_libc_ptr = *(uint64_t **)(void *)(s_base + 0x53E3BE0ULL);
    if (!need_libc_ptr || *need_libc_ptr != 1ULL) return 15;

    /* Verify Orbis Entry Stack preparation */
    uint64_t rsp_top = 0, rdi_arg = 0;
    if (bbios_prepare_orbis_entry_stack(&rsp_top, &rdi_arg) != 0) return 16;
    if (((rsp_top + 8ULL) & 15ULL) != 0ULL || *(uint64_t *)(uintptr_t)rsp_top != 0ULL) return 17;
    if (*(uint32_t *)(uintptr_t)rdi_arg != 1U) return 18;
    const char *argv0 = *(const char **)(uintptr_t)(rdi_arg + 8ULL);
    if (!argv0 || strcmp(argv0, "/app0/eboot.bin") != 0) return 19;

    /* Dispatch _init_env, malloc/free, __cxa_guard_acquire/release, and sceVideoOutOpen via GOT */
    bbios_x64_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fs_base = bbios_get_initial_tls_base();

    uint64_t fake_stack[8] = {0};
    fake_stack[4] = 0x12345678ULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rip = *(uint64_t *)(void *)(s_base + 0x53E4690ULL); /* _init_env GOT */
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rip != 0x12345678ULL) return 20;

    /* Dispatch malloc(256) + free() */
    fake_stack[4] = 0x12345678ULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 256ULL;
    ctx.rip = bbios_hle_lookup_nid("libc", "gQX+4GDQjpM");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax == 0ULL || (ctx.rax & 15ULL) != 0ULL) return 21;
    uint64_t heap_blk = ctx.rax;
    fake_stack[4] = 0x12345678ULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = heap_blk;
    ctx.rip = bbios_hle_lookup_nid("libc", "tIhsqj0qsFE");
    if (!bbios_hle_try_dispatch(&ctx)) return 22;

    uint16_t wide_left[] = {65, 0, 66};
    uint16_t wide_right[] = {65, 0, 67};
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)wide_left;
    ctx.rsi = 66;
    ctx.rdx = 3;
    ctx.rip = bbios_hle_lookup_nid("libc", "fnUEjBCNRVU");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != (uint64_t)(uintptr_t)&wide_left[2]) return 27;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rsi = (uint64_t)(uintptr_t)wide_right;
    ctx.rip = bbios_hle_lookup_nid("libc", "QJ5xVfKkni0");
    if (!bbios_hle_try_dispatch(&ctx) || (int64_t)ctx.rax >= 0) return 28;

    uint32_t sema_out[] = {0, 0x12345678U};
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)sema_out;
    ctx.rsi = (uint64_t)(uintptr_t)"test sema";
    ctx.rdx = 0;
    ctx.rcx = 0;
    ctx.r8 = 1;
    ctx.r9 = 0;
    ctx.rip = bbios_hle_lookup_nid("libkernel", "188x57JYp0g");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax || sema_out[1] != 0x12345678U) return 60;
    uint32_t timeout_us = 1000;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = sema_out[0];
    ctx.rsi = 1;
    ctx.rdx = (uint64_t)(uintptr_t)&timeout_us;
    ctx.rip = bbios_hle_lookup_nid("libkernel", "Zxa0VhQVTsk");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != BBIOS_ORBIS_ERROR_ETIMEDOUT) return 61;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rip = bbios_hle_lookup_nid("libkernel", "4czppHBiriw");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax) return 62;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rip = bbios_hle_lookup_nid("libkernel", "Zxa0VhQVTsk");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax) return 63;

    char short_asset_path[1024], explicit_asset_path[1024];
    if (bbios_hle_translate_orbis_path("/app0/sound/test.rpc", short_asset_path, sizeof(short_asset_path)) ||
        bbios_hle_translate_orbis_path("/app0/dvdroot_ps4/sound/test.rpc", explicit_asset_path, sizeof(explicit_asset_path)) ||
        strcmp(short_asset_path, explicit_asset_path) != 0) return 64;

    /* Dispatch sceVideoOutOpen via GOT & verify milestone flag + call trace */
    if (bbios_hle_reached_video_or_gnm()) return 23;
    fake_stack[4] = 0x12345678ULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 1ULL;
    ctx.rip = *(uint64_t *)(void *)(s_base + 0x53E4EE8ULL);
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 1ULL || !bbios_hle_reached_video_or_gnm()) return 24;
    if (bbios_hle_get_unique_called_count() < 4) return 25;

    uint32_t attr[11];
    memset(attr, 0xff, sizeof(attr));
    const uint32_t expected_attr[11] = {0x80000000U, 1, 0, 1280, 720, 1344, 0, 0, 0, 0, UINT32_MAX};
    fake_stack[5] = 1344;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)attr;
    ctx.rsi = 0x80000000U;
    ctx.rdx = 1;
    ctx.rcx = 0;
    ctx.r8 = 1280;
    ctx.r9 = 720;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "i6-sR91Wt-4");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 1344) return 65;
    for (unsigned i = 0; i < 11; ++i) {
        if (attr[i] != expected_attr[i]) return 66;
    }

    /* Verify VideoOut RegisterBuffers + FlipStatus + AddFlipEvent + Equeue delivery */
    uint64_t vo_eq = 0ULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)&vo_eq;
    ctx.rsi = (uint64_t)(uintptr_t)"flip_eq";
    ctx.rip = bbios_hle_lookup_nid("libkernel", "D0OdFMjp46I");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || vo_eq == 0ULL) return 90;

    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = vo_eq;
    ctx.rsi = 1ULL;
    ctx.rdx = 0xCAFEBABEULL;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "HXzjK9yI30k");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL) return 91;

    uint64_t disp_bufs[2] = {0x800100000ULL, 0x800900000ULL};
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 1ULL;
    ctx.rsi = 0ULL;
    ctx.rdx = (uint64_t)(uintptr_t)disp_bufs;
    ctx.rcx = 2ULL;
    ctx.r8  = (uint64_t)(uintptr_t)attr;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "w3BY+tAEiQY");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL) return 92;

    uint64_t flip_st[8] = {0};
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 1ULL;
    ctx.rsi = (uint64_t)(uintptr_t)flip_st;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "SbU3dwp80lQ");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || flip_st[0] != 0ULL ||
        (int64_t)flip_st[3] != -1 || (int32_t)(flip_st[7] & 0xFFFFFFFFULL) != -1) return 93;

    if (bbios_hle_complete_videoout_flip(1U, 0, 0x2A) != 0) return 94;

    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 1ULL;
    ctx.rsi = (uint64_t)(uintptr_t)flip_st;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "SbU3dwp80lQ");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || flip_st[0] != 1ULL ||
        (int64_t)flip_st[3] != 0x2A || (int32_t)(flip_st[7] & 0xFFFFFFFFULL) != 0) return 95;

    uint8_t kevent_out[32] = {0};
    int32_t kevent_num = 0;
    uint32_t zero_timo = 0U;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = vo_eq;
    ctx.rsi = (uint64_t)(uintptr_t)kevent_out;
    ctx.rdx = 1ULL;
    ctx.rcx = (uint64_t)(uintptr_t)&kevent_num;
    ctx.r8  = (uint64_t)(uintptr_t)&zero_timo;
    ctx.rip = bbios_hle_lookup_nid("libkernel", "fzyMKs9kim0");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || kevent_num != 1) return 96;
    if (*(uint64_t *)(void *)kevent_out != 0x6ULL || *(int16_t *)(void *)(kevent_out + 8) != -13 ||
        *(uint64_t *)(void *)(kevent_out + 24) != 0xCAFEBABEULL) return 97;

    int64_t decoded_arg = -1;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)kevent_out;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "U2JJtSqNKZI");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL) return 98;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)kevent_out;
    ctx.rsi = (uint64_t)(uintptr_t)&decoded_arg;
    ctx.rip = bbios_hle_lookup_nid("libSceVideoOut", "rWUTcKdkUzQ");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || decoded_arg != 0x2A) return 99;

    /* Verify Thin2DThin (14) and Display2DThin (10) macro-tile roundtrip + PlayGo LOCAL_FAST */
    static uint8_t linear_src[128 * 64 * 4];
    static uint8_t tiled_buf[128 * 64 * 4];
    static uint8_t linear_dst[128 * 64 * 4];
    for (size_t i = 0; i < sizeof(linear_src); ++i) linear_src[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    if (!bbios_tile_rgba8_2d(linear_src, 128U, 64U, 128U, 64U, 14U, true, tiled_buf, sizeof(tiled_buf)) ||
        !bbios_detile_rgba8_2d(tiled_buf, sizeof(tiled_buf), 128U, 64U, 128U, 64U, 14U, true, linear_dst)) return 101;
    for (size_t i = 0; i < sizeof(linear_src); ++i) if (linear_src[i] != linear_dst[i]) return 101;
    if (!bbios_tile_rgba8_2d(linear_src, 128U, 64U, 128U, 64U, 10U, false, tiled_buf, sizeof(tiled_buf)) ||
        !bbios_detile_rgba8_2d(tiled_buf, sizeof(tiled_buf), 128U, 64U, 128U, 64U, 10U, false, linear_dst)) return 102;
    for (size_t i = 0; i < sizeof(linear_src); ++i) if (linear_src[i] != linear_dst[i]) return 102;

    int32_t pg_handle = 0;
    uint16_t pg_id = 0;
    int8_t pg_locus = 0;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)(uintptr_t)&pg_handle;
    ctx.rsi = 0ULL;
    ctx.rip = bbios_hle_lookup_nid("libScePlayGo", "M1Gma1ocrGE");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || pg_handle != 1) return 103;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = (uint64_t)pg_handle;
    ctx.rsi = (uint64_t)(uintptr_t)&pg_id;
    ctx.rdx = 1ULL;
    ctx.rcx = (uint64_t)(uintptr_t)&pg_locus;
    ctx.rip = bbios_hle_lookup_nid("libScePlayGo", "uWIYLFkkwqk");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax != 0ULL || pg_locus != 3) return 104;

    uint64_t flog_tramp = bbios_hle_lookup_nid("libc", "jjjRS7l1MPM");
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 0;
    ctx.ymm[0].f32[0] = 64.0f;
    ctx.rip = flog_tramp;
    if (!bbios_hle_try_dispatch(&ctx) ||
        ctx.ymm[0].f32[0] < 4.1588f || ctx.ymm[0].f32[0] > 4.1590f) return 67;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 1;
    ctx.ymm[0].f32[0] = 100.0f;
    ctx.rip = flog_tramp;
    if (!bbios_hle_try_dispatch(&ctx) || ctx.ymm[0].f32[0] != 2.0f) return 68;

    const uint32_t pm4[] = {0x80000000U, 0xc0004600U, 0};
    bbios_pm4_stats_t stats = {0, 0};
    if (!bbios_gnm_scan_pm4(pm4, 3, &stats) || stats.packets != 2 || stats.barriers != 1) return 69;
    if (bbios_gnm_scan_pm4(pm4, 2, &stats) || bbios_gnm_scan_pm4(&pm4[2], 1, &stats)) return 70;
    if (!test_compute_queue()) return 84;

    uint32_t shader_registers[12] = {0x12345678U, 0, 0x10, 0x20};
    uint32_t shader_commands[40];
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rip = bbios_hle_lookup_nid("libSceGnmDriver", "bQVd5YzCal0");
    ctx.rdi = (uint64_t)(uintptr_t)shader_commands;
    ctx.rsi = 40;
    ctx.rdx = (uint64_t)(uintptr_t)shader_registers;
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax || !bbios_gnm_scan_pm4(shader_commands, 40, &stats) ||
        stats.packets != 9 || shader_commands[1] != 8 || shader_commands[2] != shader_registers[0]) return 85;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rip = bbios_hle_lookup_nid("libSceGnmDriver", "gAhCn6UiU4Y");
    ctx.rsi = 29;
    ctx.rcx = 0x40;
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rax || !bbios_gnm_scan_pm4(shader_commands, 29, &stats) ||
        stats.packets != 6 || shader_commands[1] != 0x48 || shader_commands[6] != 0x50) return 86;

    /* Dispatch exit(0) and verify ctx.rip becomes 0 instead of popping stack */
    fake_stack[4] = 0xDEADBEEFULL;
    ctx.rsp = (uint64_t)(uintptr_t)&fake_stack[4];
    ctx.rdi = 0ULL;
    ctx.rip = bbios_hle_lookup_nid("libc", "uMei1W9uyNo");
    if (!bbios_hle_try_dispatch(&ctx) || ctx.rip != 0ULL) return 26;

    /* 2. Optional Real Bloodborne v1.09 eboot.bin Full Load + 234,339 RELA + 661 JMPREL Verification */
    uint32_t real_rela = 0, real_jmprel = 0, real_stubs = 0, real_objs = 0;
    if (real_path && real_path[0] != '\0') {
        bbios_hle_init(docs_dir);
        uint8_t *r_base = NULL;
        uint64_t r_entry = 0;
        if (bbios_load_fself_or_elf_eboot(real_path, &r_base, &r_entry) != 0) return 30;
        if (r_entry != (uint64_t)(uintptr_t)(r_base + 0xA0ULL)) return 31;

        bbios_reloc_stats_t r_stats;
        if (bbios_relocate_loaded_eboot(real_path, &r_stats) != 0) return 32;
        real_rela   = r_stats.rela_applied;
        real_jmprel = r_stats.jmprel_bound;
        real_stubs  = r_stats.auto_stubbed_nids;
        real_objs   = r_stats.data_globals_bound;

        if (real_rela != 234339U || real_jmprel != 661U || real_objs == 0U) return 33;

        /* Verify _init's .init_array end pointer at +0x53E3BD8 == r_base + 0x53E5B38 */
        uint64_t init_arr_ptr = *(uint64_t *)(void *)(r_base + 0x53E3BD8ULL);
        if (init_arr_ptr != (uint64_t)(uintptr_t)(r_base + 0x53E5B38ULL)) return 34;

        /* Verify all 4,344 C++ .ctors at 0x53DB400..0x53E3BB8 relocated inside PT_LOAD[0] */
        uint64_t lo = (uint64_t)(uintptr_t)r_base;
        uint64_t hi = lo + 0x50D96DCULL;
        for (uint64_t off = 0x53DB400ULL; off <= 0x53E3BB8ULL; off += 8ULL) {
            uint64_t fn_ptr = *(uint64_t *)(void *)(r_base + off);
            if (fn_ptr <= lo || fn_ptr >= hi) return 35;
        }

        /* Verify .plt GOT slot 0x53E4690 (_init_env) & 0x53E4EE8 (sceVideoOutOpen) bound to HLE trampolines */
        uint64_t got_init_env = *(uint64_t *)(void *)(r_base + 0x53E4690ULL);
        uint64_t got_vid_open = *(uint64_t *)(void *)(r_base + 0x53E4EE8ULL);
        if (got_init_env < BBIOS_HLE_TRAMPOLINE_BASE || got_vid_open < BBIOS_HLE_TRAMPOLINE_BASE) return 36;
    }

    char out_line[256];
    snprintf(
        out_line, sizeof(out_line),
        "{\"ok\":true,\"real_rela\":%u,\"real_jmprel\":%u,\"real_stubs\":%u,\"real_objs\":%u}",
        real_rela, real_jmprel, real_stubs, real_objs
    );
    puts(out_line);
    bbios_memory_shutdown();
    return 0;
}
"""


class TestOrbisHleAndDarwinPlatform(unittest.TestCase):
    C_SOURCES = [
        PLATFORM_DIR / "ios_memory_mach.c",
        PLATFORM_DIR / "orbis_elf_relocator.c",
        PLATFORM_DIR / "darwin_sync_kqueue.c",
        PLATFORM_DIR / "ios_hle_abi.c",
        PLATFORM_DIR / "gnm_compute_queue.c",
        PLATFORM_DIR / "gnm_gfx_draw.c",
        HLE_DIR / "orbis_libc.c",
        HLE_DIR / "orbis_libkernel.c",
        HLE_DIR / "orbis_fios2.c",
        HLE_DIR / "orbis_subsystems.c",
    ]

    REQUIRED_NIDS_BY_MODULE = {
        "libc": [
            "init_env",
            "_init_env",
            "_sceLibcInit",
            "atexit",
            "__cxa_atexit",
            "__cxa_guard_acquire",
            "__cxa_guard_release",
            "__cxa_guard_abort",
            "__cxa_pure_virtual",
            "exit",
            "_Exit",
            "abort",
            "malloc",
            "free",
            "calloc",
            "realloc",
            "posix_memalign",
            "aligned_alloc",
            "_Znwm",
            "_Znam",
            "_ZdlPv",
            "_ZdaPv",
            "_ZnwmRKSt9nothrow_t",
            "_ZnamRKSt9nothrow_t",
            "_ZdlPvRKSt9nothrow_t",
            "_ZdaPvRKSt9nothrow_t",
            "memcpy",
            "memmove",
            "memset",
            "memcmp",
            "memchr",
            "strlen",
            "strcpy",
            "strncpy",
            "strcat",
            "strncat",
            "strcmp",
            "strncmp",
            "strcasecmp",
            "strncasecmp",
            "strchr",
            "strrchr",
            "strstr",
            "strtol",
            "strtoul",
            "strtoll",
            "strtoull",
            "atoi",
            "qsort",
            "bsearch",
            "rand",
            "srand",
            "getenv",
            "time",
            "clock",
            "fopen",
            "fclose",
            "fread",
            "fwrite",
            "fseek",
            "ftell",
            "fflush",
            "mtx_init",
            "mtx_lock",
            "mtx_trylock",
            "mtx_unlock",
            "mtx_destroy",
            "cnd_init",
            "cnd_wait",
            "cnd_signal",
            "cnd_broadcast",
            "cnd_destroy",
            "tss_create",
            "tss_get",
            "tss_set",
        ],
        "libkernel": [
            "sceKernelCreateEqueue",
            "sceKernelWaitEqueue",
            "sceKernelAddUserEvent",
            "sceKernelTriggerUserEvent",
            "scePthreadMutexInit",
            "scePthreadMutexLock",
            "scePthreadMutexUnlock",
            "pthread_mutex_init",
            "pthread_mutex_lock",
            "pthread_mutex_unlock",
            "scePthreadCondInit",
            "scePthreadCondWait",
            "scePthreadCondSignal",
            "scePthreadRwlockInit",
            "scePthreadRwlockRdlock",
            "scePthreadRwlockWrlock",
            "scePthreadRwlockUnlock",
            "sceKernelUsleep",
            "scePthreadCreate",
            "sceKernelAllocateDirectMemory",
            "sceKernelMapDirectMemory",
            "sceKernelMapFlexibleMemory",
            "sceKernelQueryMemoryProtection",
            "sceKernelGetDirectMemorySize",
            "sceKernelGetProcessTime",
            "sceKernelClockGettime",
            "sceKernelGetCompiledSdkVersion",
            "sceKernelIsNeoMode",
            "sceKernelGetAppInfo",
            "sceKernelOpen",
            "sceKernelRead",
            "sceKernelLseek",
            "sceKernelClose",
            "sceKernelStat",
        ],
        "libSceFios2": [
            "sceFiosInitialize",
            "sceFiosFHOpenSync",
            "sceFiosFHReadSync",
            "sceFiosFHCloseSync",
            "sceFiosFileExistsSync",
            "sceFiosFHGetSizeSync",
        ],
        "libScePad": [
            "scePadInit",
            "scePadOpen",
            "scePadReadState",
        ],
        "libSceSystemService": [
            "sceSystemServiceHideSplashScreen",
        ],
        "libSceUserService": [
            "sceUserServiceGetInitialUser",
        ],
        "libSceSaveData": [
            "sceSaveDataMount2",
            "sceSaveDataUmount",
        ],
        "libSceAudioOut": [
            "sceAudioOutOpen",
            "sceAudioOutOutput",
        ],
        "libSceSysmodule": [
            "sceSysmoduleLoadModule",
            "sceSysmoduleIsLoaded",
        ],
        "libSceRtc": [
            "sceRtcGetCurrentTick",
            "sceRtcGetCurrentClockLocalTime",
        ],
    }

    def test_all_c_units_exist(self) -> None:
        for src in self.C_SOURCES:
            self.assertTrue(src.is_file(), f"Missing required source file: {src}")

    def test_all_registered_nid_hashes_match_official_orbis_sha1_salt(self) -> None:
        reg_pattern = re.compile(
            r'bbios_hle_register_nid\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*([A-Za-z0-9_]+)\s*\)'
        )
        seen_module_nids: dict[tuple[str, str], str] = {}
        registered_by_module: dict[str, set[str]] = {}
        handler_symbols: set[str] = set()

        for src in self.C_SOURCES:
            text = src.read_text(encoding="utf-8")
            for mod, nid, sym_name, handler_fn in reg_pattern.findall(text):
                expected_nid = compute_official_orbis_nid(sym_name)
                self.assertEqual(len(nid), 11, f"Invalid NID length for {sym_name} in {src.name}")
                self.assertEqual(
                    nid,
                    expected_nid,
                    f"NID mismatch for {mod}::{sym_name} in {src.name}: got {nid}, expected {expected_nid}",
                )
                key = (mod, nid)
                self.assertNotIn(
                    key,
                    seen_module_nids,
                    f"Duplicate NID registration for {mod}::{sym_name} ({nid})",
                )
                seen_module_nids[key] = sym_name
                registered_by_module.setdefault(mod, set()).add(sym_name)
                handler_symbols.add(handler_fn)

        self.assertGreaterEqual(len(seen_module_nids), 240)

        for mod, req_syms in self.REQUIRED_NIDS_BY_MODULE.items():
            self.assertIn(mod, registered_by_module, f"Module {mod} has no registered NIDs")
            for sym in req_syms:
                self.assertIn(
                    sym,
                    registered_by_module[mod],
                    f"Required Orbis symbol {mod}::{sym} is not registered",
                )

        all_c_code = "\n".join(p.read_text(encoding="utf-8") for p in self.C_SOURCES)
        for handler_fn in handler_symbols:
            fn_def_re = re.compile(
                rf"(?:\buint64_t\s+{re.escape(handler_fn)}\s*\(|DEF_UNARY_F(?:32|64)_MATH\(\s*{re.escape(handler_fn)}\b)"
            )
            self.assertRegex(
                all_c_code,
                fn_def_re,
                f"Registered handler '{handler_fn}' has no matching uint64_t definition",
            )

    def test_generated_orbis_nids_header_compatibility(self) -> None:
        gen_hdr = (INCLUDE_DIR / "bbios" / "generated_orbis_nids.h").read_text(encoding="utf-8")
        thunk_decls = re.findall(r"\buint64_t\s+(bbios_thunk_[A-Za-z0-9_]+)\s*\(", gen_hdr)
        self.assertGreater(len(thunk_decls), 0)

        all_c_code = "\n".join(p.read_text(encoding="utf-8") for p in self.C_SOURCES)
        for thunk in thunk_decls:
            self.assertRegex(
                all_c_code,
                re.compile(rf"\buint64_t\s+{re.escape(thunk)}\s*\("),
                f"Thunk {thunk} from generated_orbis_nids.h missing from src/platform or src/hle",
            )

    def test_headers_preserve_swift_abi_and_wave2_relocator_trace_apis(self) -> None:
        hle_h = (INCLUDE_DIR / "bbios" / "bbios_hle.h").read_text(encoding="utf-8")
        mem_h = (INCLUDE_DIR / "bbios" / "bbios_memory.h").read_text(encoding="utf-8")
        abi_c = (PLATFORM_DIR / "ios_hle_abi.c").read_text(encoding="utf-8")

        self.assertIn('#include "bbios/aot_abi.h"', hle_h)
        self.assertNotIn('#include "bbios/bbios_cpu.h"', hle_h)
        self.assertIn("#define BBIOS_MAX_HLE_SYMBOLS    4096", abi_c)

        for required_decl in (
            "bbios_hle_init",
            "bbios_hle_register_nid",
            "bbios_hle_resolve_or_stub_nid",
            "bbios_hle_try_dispatch",
            "bbios_hle_get_unique_called_count",
            "bbios_hle_get_unique_called_at",
            "bbios_hle_reached_video_or_gnm",
            "bbios_hle_set_pad_state",
        ):
            self.assertIn(required_decl, hle_h)

        for required_mem_decl in (
            "is_12gb_class_device",
            "bbios_memory_is_12gb_class_device",
            "bbios_load_fself_or_elf_eboot",
            "bbios_reloc_stats_t",
            "bbios_relocate_loaded_eboot",
            "bbios_prepare_orbis_entry_stack",
        ):
            self.assertIn(required_mem_decl, mem_h)

    @unittest.skipUnless(shutil.which("clang") and shutil.which("llvm-nm"), "clang + llvm-nm required")
    def test_cross_compiles_arm64_apple_ios17_zero_warnings_and_symbol_consistency(self) -> None:
        clang_bin = shutil.which("clang")
        nm_bin = shutil.which("llvm-nm")
        assert clang_bin is not None and nm_bin is not None

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sdk_inc = tmp_path / "mock_ios_sdk"
            for rel_hdr, content in MOCK_DARWIN_IOS_HEADERS.items():
                hdr_file = sdk_inc / rel_hdr
                hdr_file.parent.mkdir(parents=True, exist_ok=True)
                hdr_file.write_text(content, encoding="utf-8")

            obj_files: list[Path] = []
            for src in self.C_SOURCES:
                obj = tmp_path / f"{src.stem}.o"
                cmd = [
                    clang_bin,
                    "--target=arm64-apple-ios17.0",
                    "-std=c17",
                    "-Wall",
                    "-Wextra",
                    "-Wno-comment",
                    "-Werror",
                    "-fno-fast-math",
                    f"-I{INCLUDE_DIR}",
                    f"-isystem{sdk_inc}",
                    "-c",
                    str(src),
                    "-o",
                    str(obj),
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"ARM64 iOS compilation failed for {src.name}:\n{proc.stderr}",
                )
                obj_files.append(obj)

            defined_globals: dict[str, str] = {}
            undefined_refs: set[str] = set()

            for obj in obj_files:
                nm_proc = subprocess.run([nm_bin, "-g", str(obj)], capture_output=True, text=True, check=True)
                for line in nm_proc.stdout.splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[0] == "U":
                        undefined_refs.add(parts[1])
                    elif len(parts) >= 3 and parts[1] in ("T", "D", "S", "C"):
                        sym = parts[2]
                        self.assertNotIn(
                            sym,
                            defined_globals,
                            f"Duplicate global symbol {sym} in {obj.name} and {defined_globals.get(sym)}",
                        )
                        defined_globals[sym] = obj.name

            unresolved_bbios = [s for s in undefined_refs if s.startswith("_bbios_") and s not in defined_globals]
            self.assertEqual(
                unresolved_bbios,
                [],
                f"Unresolved internal bbios_* symbols across platform/hle: {unresolved_bbios}",
            )

            self.assertIn("_kqueue", undefined_refs)
            self.assertIn("_kevent", undefined_refs)
            self.assertIn("_os_proc_available_memory", undefined_refs)
            self.assertIn("_bbios_load_fself_or_elf_eboot", defined_globals)
            self.assertIn("_bbios_relocate_loaded_eboot", defined_globals)
            self.assertIn("_bbios_prepare_orbis_entry_stack", defined_globals)
            self.assertIn("_bbios_hle_resolve_or_stub_nid", defined_globals)

    @unittest.skipUnless(
        shutil.which("clang") and (sys.platform != "win32" or (shutil.which("lld-link") and shutil.which("llvm-dlltool"))),
        "Native C17 linker toolchain required",
    )
    def test_live_native_load_and_relocate_eboot_and_hle_dispatch(self) -> None:
        clang_bin = shutil.which("clang")
        assert clang_bin is not None

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            synth_fself = tmp_path / "synthetic_eboot.bin"
            synth_fself.write_bytes(build_synthetic_Compressed_fself())
            docs_dir = tmp_path / "Documents"
            docs_dir.mkdir(parents=True, exist_ok=True)

            harness_c = tmp_path / "harness.c"
            harness_c.write_text(NATIVE_HARNESS_C, encoding="utf-8")

            if sys.platform == "win32":
                win_inc = tmp_path / "mock_win_sdk"
                for rel_hdr, content in MOCK_WIN32_HEADERS.items():
                    hf = win_inc / rel_hdr
                    hf.parent.mkdir(parents=True, exist_ok=True)
                    hf.write_text(content, encoding="utf-8")

                dlltool = shutil.which("llvm-dlltool")
                lld_link = shutil.which("lld-link")
                assert dlltool is not None and lld_link is not None

                k32_def, k32_lib = tmp_path / "k32.def", tmp_path / "k32.lib"
                ucrt_def, ucrt_lib = tmp_path / "ucrt.def", tmp_path / "ucrt.lib"
                k32_def.write_text(KERNEL32_DEF, encoding="utf-8")
                ucrt_def.write_text(UCRTBASE_DEF, encoding="utf-8")
                subprocess.run([dlltool, "-m", "i386:x86-64", "-d", str(k32_def), "-l", str(k32_lib)], check=True)
                subprocess.run([dlltool, "-m", "i386:x86-64", "-d", str(ucrt_def), "-l", str(ucrt_lib)], check=True)

                # Minimal CRT entry calling main(argc, argv)
                entry_c = tmp_path / "win_entry.c"
                entry_c.write_text(
                    """
                    int _fltused = 0;
                    void exit(int code);
                    extern char ***__p___argv(void);
                    extern int *__p___argc(void);
                    int _configure_narrow_argv(int mode);
                    int _initialize_narrow_environment(void);
                    int main(int argc, char **argv);
                    void mainCRTStartup(void) {
                        _configure_narrow_argv(1);
                        _initialize_narrow_environment();
                        int rc = main(*__p___argc(), *__p___argv());
                        exit(rc);
                    }
                    """,
                    encoding="utf-8",
                )
                ucrt_def.write_text(
                    UCRTBASE_DEF + "_configure_narrow_argv\n_initialize_narrow_environment\n__p___argc\n__p___argv\n",
                    encoding="utf-8",
                )
                subprocess.run([dlltool, "-m", "i386:x86-64", "-d", str(ucrt_def), "-l", str(ucrt_lib)], check=True)

                objs: list[str] = []
                for src in [*self.C_SOURCES, harness_c, entry_c]:
                    obj = tmp_path / f"{src.stem}.obj"
                    c_proc = subprocess.run(
                        [
                            clang_bin,
                            "--target=x86_64-pc-windows-msvc",
                            "-std=c17",
                            "-mno-stack-arg-probe",
                            "-Wno-comment",
                            "-D_Thread_local=",
                            f"-I{INCLUDE_DIR}",
                            f"-isystem{win_inc}",
                            "-c",
                            str(src),
                            "-o",
                            str(obj),
                        ],
                        capture_output=True,
                        text=True,
                    )
                    self.assertEqual(c_proc.returncode, 0, f"Win32 compile failed on {src.name}:\n{c_proc.stderr}")
                    objs.append(str(obj))

                exe_out = tmp_path / "harness.exe"
                l_proc = subprocess.run(
                    [
                        lld_link,
                        "/SUBSYSTEM:CONSOLE",
                        "/STACK:8388608,1048576",
                        "/ENTRY:mainCRTStartup",
                        f"/OUT:{exe_out}",
                        *objs,
                        str(k32_lib),
                        str(ucrt_lib),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(l_proc.returncode, 0, f"lld-link failed:\n{l_proc.stderr}\n{l_proc.stdout}")
            else:
                exe_out = tmp_path / "harness"
                extra = [] if sys.platform == "darwin" else ["-lpthread", "-lm"]
                c_proc = subprocess.run(
                    [
                        clang_bin,
                        "-std=c17",
                        "-Wno-comment",
                        f"-I{INCLUDE_DIR}",
                        *[str(s) for s in self.C_SOURCES],
                        str(harness_c),
                        *extra,
                        "-o",
                        str(exe_out),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(c_proc.returncode, 0, f"Host compile failed:\n{c_proc.stderr}")

            args = [str(exe_out), str(synth_fself), str(docs_dir)]
            if REAL_EBOOT_PATH.is_file():
                args.append(str(REAL_EBOOT_PATH))

            run_proc = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(
                run_proc.returncode,
                0,
                f"Live native harness exited with code {run_proc.returncode}:\nstdout={run_proc.stdout}\nstderr={run_proc.stderr}",
            )
            payload = json.loads(run_proc.stdout.strip().splitlines()[-1])
            self.assertTrue(payload["ok"])
            if REAL_EBOOT_PATH.is_file():
                self.assertEqual(payload["real_rela"], 234339)
                self.assertEqual(payload["real_jmprel"], 661)
                self.assertGreater(payload["real_objs"], 0)
                self.assertGreater(payload["real_stubs"], 0)


if __name__ == "__main__":
    unittest.main()
