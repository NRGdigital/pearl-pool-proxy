package audit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/NRGdigital/pearl-pool-proxy/internal/config"
)

// Receipt is the canonical pearl.audit.v1 document persisted locally and submitted to api.pearl.observer/v1/audits.
type Receipt struct {
	SchemaVersion          string                 `json:"schema_version"`
	ReceiptID              string                 `json:"receipt_id"`
	ReceiptSHA256          string                 `json:"receipt_sha256"`
	ProxyVersion           string                 `json:"proxy_version"`
	SetupMode              string                 `json:"setup_mode,omitempty"`
	StartedAt              int64                  `json:"started_at"`
	CapturedAt             int64                  `json:"captured_at"`
	DurationSec            int64                  `json:"duration_sec"`
	ActiveMiningSec        int64                  `json:"active_mining_sec"`
	WorkerCount            int                    `json:"worker_count,omitempty"`
	Pool                   PoolInfo               `json:"pool"`
	Miner                  MinerInfo              `json:"miner"`
	Stratum                StratumStats           `json:"stratum"`
	HashrateReconciliation HashrateReconciliation `json:"hashrate_reconciliation"`
	DevFeeWatchdog         *WatchdogStats         `json:"devfee_watchdog,omitempty"`
	DevFeeDestinations     []DevFeeDestination    `json:"devfee_destinations"`
	Workers                []WorkerStats          `json:"workers,omitempty"`
	GPUs                   []GPUTelemetry         `json:"gpus,omitempty"`
	Capabilities           *Capabilities          `json:"capabilities,omitempty"`
}

// BuildReceipt snapshots current State into a signed pearl.audit.v1 Receipt.
func (s *State) BuildReceipt(now time.Time) (*Receipt, error) {
	s.mu.RLock()
	nowUTC := now.UTC()
	activeSec := s.activeMiningSecondsLocked(nowUTC)
	denom := s.effectiveMiningSecondsLocked(nowUTC)
	durationSec := int64(nowUTC.Sub(s.startedAt).Seconds())
	if durationSec < 0 {
		durationSec = 0
	}
	pool, miner, stratumStats, recon, wd, devfeeDests := s.buildCoreWithDevFeeLocked(activeSec, denom)
	// Strip transient operational LastError from canonical signed receipt.
	wd.LastError = ""
	workers := s.buildWorkersLocked(nowUTC, denom)
	gpus := s.buildCalibratedGPUsLocked(nowUTC, recon.ProxyVerifiedHS, denom)
	caps := s.buildCapabilitiesLocked()
	mode := s.cfg.Mode
	if mode == "" {
		mode = config.ModeRig
	}
	workerCount := len(workers)
	if workerCount == 0 && strings.TrimSpace(miner.WorkerName) != "" {
		workerCount = 1
	}
	var wdPtr *WatchdogStats
	if mode == config.ModeRig || wd.PollsTotal > 0 || wd.BypassEventsCount > 0 {
		wdCopy := wd
		wdPtr = &wdCopy
	}
	startedUnix := s.startedAt.Unix()
	s.mu.RUnlock()

	id, err := newReceiptID()
	if err != nil {
		return nil, err
	}
	r := &Receipt{
		SchemaVersion:          SchemaVersion,
		ReceiptID:              id,
		ProxyVersion:           config.Version,
		SetupMode:              mode,
		StartedAt:              startedUnix,
		CapturedAt:             nowUTC.Unix(),
		DurationSec:            durationSec,
		ActiveMiningSec:        int64(math.Round(activeSec)),
		WorkerCount:            workerCount,
		Pool:                   pool,
		Miner:                  miner,
		Stratum:                stratumStats,
		HashrateReconciliation: recon,
		DevFeeWatchdog:         wdPtr,
		DevFeeDestinations:     devfeeDests,
		Workers:                workers,
		GPUs:                   gpus,
		Capabilities:           &caps,
	}
	digest, err := ComputeReceiptSHA256(r)
	if err != nil {
		return nil, err
	}
	r.ReceiptSHA256 = digest
	return r, nil
}

// ComputeReceiptSHA256 returns the lowercase hex SHA-256 of the canonical receipt JSON with receipt_sha256 omitted.
func ComputeReceiptSHA256(r *Receipt) (string, error) {
	raw, err := marshalNoEscape(r)
	if err != nil {
		return "", err
	}
	return ComputeRawReceiptSHA256(raw)
}

// ComputeRawReceiptSHA256 computes the canonical SHA-256 digest directly from arbitrary receipt JSON bytes.
func ComputeRawReceiptSHA256(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("decode receipt JSON: %w", err)
	}
	delete(obj, "receipt_sha256")
	canonical, err := CanonicalJSON(obj)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyReceiptSHA256 verifies that raw receipt JSON matches its embedded receipt_sha256 field.
func VerifyReceiptSHA256(raw []byte) (claimed string, computed string, ok bool, err error) {
	var envelope struct {
		ReceiptSHA256 string `json:"receipt_sha256"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return "", "", false, err
	}
	computed, err = ComputeRawReceiptSHA256(raw)
	if err != nil {
		return envelope.ReceiptSHA256, "", false, err
	}
	claimed = strings.ToLower(strings.TrimSpace(envelope.ReceiptSHA256))
	return claimed, computed, claimed != "" && claimed == computed, nil
}

// CanonicalJSON renders a deterministic, key-sorted, compact UTF-8 JSON representation
// designed for exact byte-for-byte parity between Go and ECMAScript (JSON.stringify).
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := marshalNoEscape(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case json.Number:
		s, err := normalizeJSONNumber(val.String())
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case float64:
		s, err := normalizeFloat(val)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case int:
		buf.WriteString(strconv.Itoa(val))
	case int64:
		buf.WriteString(strconv.FormatInt(val, 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(val, 10))
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := marshalNoEscape(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		// Normalize arbitrary structs/slices via round-trip through json.Number.
		raw, err := marshalNoEscape(val)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return writeCanonical(buf, generic)
	}
	return nil
}

func normalizeJSONNumber(raw string) (string, error) {
	// Keep integer tokens exact (avoid float64 precision loss on int64 timestamps/counts).
	if !strings.ContainsAny(raw, ".eE") {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return strconv.FormatInt(n, 10), nil
		}
		if u, err := strconv.ParseUint(raw, 10, 64); err == nil {
			return strconv.FormatUint(u, 10), nil
		}
	}
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return "", err
	}
	return normalizeFloat(f)
}

func normalizeFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", errors.New("non-finite float cannot be serialized to JSON")
	}
	if f == 0 {
		return "0", nil
	}
	abs := math.Abs(f)
	if abs >= 1e-6 && abs < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64), nil
	}
	// Match ECMAScript exponent formatting (e+21, e-7 instead of e+07 / e-07).
	s := strconv.FormatFloat(f, 'e', -1, 64)
	idx := strings.IndexByte(s, 'e')
	if idx < 0 {
		return s, nil
	}
	mantissa := s[:idx]
	sign := s[idx+1 : idx+2]
	exp := strings.TrimLeft(s[idx+2:], "0")
	if exp == "" {
		exp = "0"
	}
	return mantissa + "e" + sign + exp, nil
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SaveReceipt writes audit_receipt_<id>.json atomically to dir and returns the saved file path.
func SaveReceipt(dir string, r *Receipt) (string, error) {
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create receipt dir: %w", err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return "", err
	}
	name := fmt.Sprintf("audit_receipt_%s.json", r.ReceiptID)
	finalPath := filepath.Join(dir, name)
	tmpPath := finalPath + ".tmp"
	if err := os.WriteFile(tmpPath, buf.Bytes(), 0o644); err != nil {
		return "", fmt.Errorf("write temp receipt: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("rename receipt: %w", err)
	}
	return finalPath, nil
}

// SubmitResult captures local persistence + optional HTTP POST outcome.
type SubmitResult struct {
	ReceiptID      string `json:"receipt_id"`
	ReceiptSHA256  string `json:"receipt_sha256"`
	SavedPath      string `json:"saved_path"`
	Submitted      bool   `json:"submitted"`
	DryRun         bool   `json:"dry_run"`
	ReportURL      string `json:"report_url"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	ServerResponse string `json:"server_response,omitempty"`
	SubmitError    string `json:"submit_error,omitempty"`
}

// PersistAndSubmit builds a receipt, saves audit_receipt_<id>.json locally, and POSTs it to reportURL unless dryRun is true.
func PersistAndSubmit(ctx context.Context, client *http.Client, state *State, receiptDir, reportURL string, dryRun bool) (*Receipt, *SubmitResult, error) {
	r, err := state.BuildReceipt(time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	savedPath, err := SaveReceipt(receiptDir, r)
	if err != nil {
		return r, nil, err
	}
	res := &SubmitResult{
		ReceiptID:     r.ReceiptID,
		ReceiptSHA256: r.ReceiptSHA256,
		SavedPath:     savedPath,
		DryRun:        dryRun,
		ReportURL:     reportURL,
	}
	if dryRun || strings.TrimSpace(reportURL) == "" {
		return r, res, nil
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	body, err := marshalNoEscape(r)
	if err != nil {
		res.SubmitError = err.Error()
		return r, res, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reportURL, bytes.NewReader(body))
	if err != nil {
		res.SubmitError = err.Error()
		return r, res, nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pearl-pool-proxy/"+config.Version)

	resp, err := client.Do(req)
	if err != nil {
		res.SubmitError = err.Error()
		return r, res, nil
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	res.HTTPStatus = resp.StatusCode
	res.ServerResponse = strings.TrimSpace(string(respBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		res.Submitted = true
	} else {
		res.SubmitError = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, res.ServerResponse)
	}
	return r, res, nil
}

func newReceiptID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
