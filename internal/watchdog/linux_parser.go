package watchdog

import (
	"regexp"
	"strconv"
	"strings"
)

var ssProcRegex = regexp.MustCompile(`\("([^"]+)",pid=(\d+)`)

// ParseLinuxSS parses `ss -tnp` output and returns outbound TCP SocketRecords
// whose process name matches procFilter (case-insensitive substring).
func ParseLinuxSS(output, procFilter string) []SocketRecord {
	filter := strings.ToLower(strings.TrimSpace(procFilter))
	if filter == "" {
		return nil
	}
	var out []SocketRecord
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "State ") {
			continue
		}
		fields := strings.Fields(line)
		// Expected ss -tnp line: State Recv-Q Send-Q LocalAddress:Port PeerAddress:Port Process
		if len(fields) < 6 {
			continue
		}
		state := strings.ToUpper(fields[0])
		if state != "ESTAB" && state != "SYN-SENT" {
			continue
		}
		localAddr := fields[3]
		remoteAddr := fields[4]
		procCol := strings.Join(fields[5:], " ")

		matches := ssProcRegex.FindAllStringSubmatch(procCol, -1)
		for _, m := range matches {
			procName := m[1]
			if !strings.Contains(strings.ToLower(procName), filter) {
				continue
			}
			pid, _ := strconv.Atoi(m[2])
			out = append(out, SocketRecord{
				PID:        pid,
				Process:    procName,
				LocalAddr:  localAddr,
				RemoteAddr: remoteAddr,
				State:      state,
			})
			break
		}
	}
	return out
}
