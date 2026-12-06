package watchdog

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"
)

// ParseWindowsTasklistCSV parses `tasklist /FO CSV /NH` output and returns all PIDs
// whose executable name matches procFilter (case-insensitive substring).
func ParseWindowsTasklistCSV(output, procFilter string) map[int]string {
	pids := make(map[int]string)
	filter := strings.ToLower(strings.TrimSpace(procFilter))
	if filter == "" {
		return pids
	}
	r := csv.NewReader(strings.NewReader(output))
	r.FieldsPerRecord = -1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) < 2 {
			continue
		}
		imgName := strings.TrimSpace(rec[0])
		if !strings.Contains(strings.ToLower(imgName), filter) {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(rec[1]))
		if err != nil || pid <= 0 {
			continue
		}
		pids[pid] = imgName
	}
	return pids
}

// ParseWindowsNetstat parses `netstat -ano` output and returns outbound TCP SocketRecords
// belonging to any PID in targetPIDs.
func ParseWindowsNetstat(output string, targetPIDs map[int]string) []SocketRecord {
	if len(targetPIDs) == 0 {
		return nil
	}
	var out []SocketRecord
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		// Expected TCP line: TCP <local> <remote> <state> <pid>
		if len(fields) < 5 {
			continue
		}
		if !strings.EqualFold(fields[0], "TCP") {
			continue
		}
		state := strings.ToUpper(fields[3])
		if state != "ESTABLISHED" && state != "SYN_SENT" {
			continue
		}
		pid, err := strconv.Atoi(fields[4])
		if err != nil {
			continue
		}
		procName, match := targetPIDs[pid]
		if !match {
			continue
		}
		out = append(out, SocketRecord{
			PID:        pid,
			Process:    procName,
			LocalAddr:  fields[1],
			RemoteAddr: fields[2],
			State:      state,
		})
	}
	return out
}
