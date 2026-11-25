//go:build linux && (386 || arm)

package serve

import "syscall"

// sysSetresuid: on 386 and arm SYS_SETRESUID takes 16-bit ids.
const sysSetresuid = syscall.SYS_SETRESUID32

// keepID is -1 as the kernel reads a uid_t: unchanged.
const keepID = ^uintptr(0)
