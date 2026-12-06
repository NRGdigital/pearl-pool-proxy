//go:build windows

package watchdog

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const processQueryLimitedInformation = 0x1000

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageW   = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

func resolveOSProcessPath(ctx context.Context, pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("invalid pid")
	}
	// 1. Fast native Win32 QueryFullProcessImageNameW (sub-millisecond, works without admin via PROCESS_QUERY_LIMITED_INFORMATION).
	if p, err := queryWindowsProcessImagePath(uint32(pid)); err == nil && p != "" {
		return p, nil
	}

	// 2. Fallback to PowerShell Get-Process / CIM query with generous startup timeout.
	resCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	cmd := fmt.Sprintf(
		"$p = Get-Process -Id %d -ErrorAction SilentlyContinue; if ($p -and $p.Path) { $p.Path } elseif ($p -and $p.MainModule) { $p.MainModule.FileName } else { (Get-CimInstance Win32_Process -Filter 'ProcessId=%d' -ErrorAction SilentlyContinue).ExecutablePath }",
		pid, pid,
	)
	out, err := exec.CommandContext(resCtx, "powershell", "-NoProfile", "-NonInteractive", "-Command", cmd).Output()
	if err != nil {
		return "", err
	}
	p := strings.TrimSpace(string(out))
	if p == "" {
		return "", errors.New("windows process path unavailable")
	}
	return p, nil
}

func queryWindowsProcessImagePath(pid uint32) (string, error) {
	h, _, err := procOpenProcess.Call(uintptr(processQueryLimitedInformation), 0, uintptr(pid))
	if h == 0 {
		return "", fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, err := procQueryFullProcessImageW.Call(
		h,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r == 0 || size == 0 {
		return "", fmt.Errorf("QueryFullProcessImageNameW(%d): %w", pid, err)
	}
	return syscall.UTF16ToString(buf[:size]), nil
}
