//go:build !windows

package watchdog

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

func resolveOSProcessPath(_ context.Context, pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("invalid pid")
	}
	if runtime.GOOS == "linux" {
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(strings.TrimSpace(target), " (deleted)"), nil
	}
	return "", errors.New("exe path resolution unsupported on " + runtime.GOOS)
}
