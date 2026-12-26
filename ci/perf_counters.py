"""Optional Linux user-thread PMU evidence, separate from wall-clock trials.

Use the public kernel perf_event_open interface on the calling thread only.
No privilege escalation, system-wide collection, or fallback guesses.
"""
import ctypes
import errno
import fcntl
import os
import platform
import struct
import sys

# Linux UAPI PERF_TYPE_HARDWARE and PERF_COUNT_HW_*.
EVENTS = {'cycles':0, 'instructions':1, 'cache_references':2, 'cache_misses':3}
SYSCALL = {'x86_64':298, 'aarch64':241}
ENABLE, DISABLE, RESET = 0x2400, 0x2401, 0x2403

def diagnostic(fn, repeats):
    report={'scope':'calling thread only, user mode; separate diagnostic loop including Python/framework and repeated model calls; not all process threads, DRAM traffic or accelerator counters',
            'calls':repeats,'events':{}}
    nr=SYSCALL.get(platform.machine()) if sys.platform=='linux' else None
    if nr is None:
        report['unavailable']='unsupported platform/architecture';return report
    libc=ctypes.CDLL(None,use_errno=True);fds={}
    for name,event in EVENTS.items():
        # PERF_ATTR_SIZE_VER0=64, disabled/exclude_kernel/exclude_hv; raw value
        # plus total time enabled & running to disclose multiplexing.
        fields=struct.pack('=IIQQQQQ',0,64,event,0,0,3,(1<<0)|(1<<5)|(1<<6))
        attr=ctypes.create_string_buffer(fields.ljust(64,b'\0'))
        fd=libc.syscall(ctypes.c_long(nr),ctypes.byref(attr),ctypes.c_int(0),ctypes.c_int(-1),ctypes.c_int(-1),ctypes.c_ulong(8))
        if fd<0:
            code=ctypes.get_errno();report['events'][name]={'unavailable':errno.errorcode.get(code,str(code))}
        else:fds[name]=fd
    if not fds:return report
    enabled={}
    try:
        for name,fd in fds.items():
            try:fcntl.ioctl(fd,RESET,0);fcntl.ioctl(fd,ENABLE,0);enabled[name]=fd
            except OSError as exc:report['events'][name]={'unavailable':errno.errorcode.get(exc.errno,str(exc.errno))}
        if enabled:
            result=None
            for _ in range(repeats):result=fn()
            for name,fd in enabled.items():
                try:
                    fcntl.ioctl(fd,DISABLE,0)
                    value,on,active=struct.unpack('=QQQ',os.read(fd,24))
                    report['events'][name]={'raw_count':value,'time_enabled_ns':on,'time_running_ns':active,
                                            'running_fraction':active/on if on else None,
                                            'valid':active>0 and on>0,'multiplexed':active<on}
                except (OSError,struct.error) as exc:report['events'][name]={'unavailable':type(exc).__name__}
            # Output validation is performed by caller, outside PMU region.
            report['last_result']=result
    finally:
        for fd in fds.values():os.close(fd)
    return report
