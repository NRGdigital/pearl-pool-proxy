package stratum

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
)

// MaxFrameBytes bounds a single newline-delimited Stratum JSON-RPC line.
// Pearl V3 plain-proof shares can reach ~2.8 MB in GPUpool's dialect, so 4 MiB gives safe headroom.
const MaxFrameBytes = 4 * 1024 * 1024

var (
	// ErrFrameTooLarge is returned when a Stratum line exceeds MaxFrameBytes.
	ErrFrameTooLarge = errors.New("stratum frame exceeds max length")

	diff1Int     *big.Int
	diff1Float   *big.Float
	twoPow256Int *big.Int
	twoPow256Flt *big.Float
	workPerDiff1 *big.Float
)

func init() {
	var ok bool
	diff1Int, ok = new(big.Int).SetString("00000000ffff0000000000000000000000000000000000000000000000000000", 16)
	if !ok {
		panic("invalid diff1 constant")
	}
	twoPow256Int = new(big.Int).Lsh(big.NewInt(1), 256)
	diff1Float = new(big.Float).SetPrec(256).SetInt(diff1Int)
	twoPow256Flt = new(big.Float).SetPrec(256).SetInt(twoPow256Int)
	// workPerDiff1 = 2^256 / DIFF1 (~ 2^32 * 65536/65535), matching TargetToDifficultyAndWork.
	workPerDiff1 = new(big.Float).SetPrec(256).Quo(twoPow256Flt, diff1Float)
}

// Message represents a raw Stratum V1 JSON-RPC 1.0/2.0 message.
type Message struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

// ReadLineBounded reads a single '\n'-terminated line up to maxBytes without bufio.Scanner's 64 KiB cap.
func ReadLineBounded(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(out)+len(chunk) > maxBytes {
			return nil, ErrFrameTooLarge
		}
		out = append(out, chunk...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(out) > 0 {
			break
		}
		return nil, err
	}
	return bytes.TrimRight(out, "\r\n"), nil
}

// ParseMessage decodes a JSON-RPC line into Message.
func ParseMessage(line []byte) (*Message, error) {
	var msg Message
	if err := json.Unmarshal(line, &msg); err != nil {
		return nil, err
	}
	return &msg, nil
}

// IDKey returns a canonical map key for a non-null JSON-RPC id.
func IDKey(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return "s:" + s, true
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		return "n:" + num.String(), true
	}
	return "r:" + string(trimmed), true
}

// IsAcceptedResponse checks a pool reply to mining.submit.
// Standard Stratum accepts when error is null/absent and result is boolean true.
func IsAcceptedResponse(msg *Message) bool {
	errTrim := bytes.TrimSpace(msg.Error)
	if len(errTrim) > 0 && !bytes.Equal(errTrim, []byte("null")) {
		return false
	}
	resTrim := bytes.TrimSpace(msg.Result)
	if bytes.Equal(resTrim, []byte("true")) {
		return true
	}
	// Some pools return {"status":"OK"} or similar; treat non-null object with status ok as accepted.
	var obj map[string]any
	if err := json.Unmarshal(resTrim, &obj); err == nil {
		if st, ok := obj["status"].(string); ok && strings.EqualFold(st, "ok") {
			return true
		}
	}
	return false
}

// BuildLocalError builds a newline-terminated Stratum V1 JSON-RPC error response preserving reqID.
func BuildLocalError(reqID json.RawMessage, code int, reason string) []byte {
	id := bytes.TrimSpace(reqID)
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	resp := struct {
		ID     json.RawMessage `json:"id"`
		Result bool            `json:"result"`
		Error  []any           `json:"error"`
	}{
		ID:     id,
		Result: false,
		Error:  []any{code, reason, nil},
	}
	b, _ := json.Marshal(resp)
	return append(b, '\n')
}

// ExtractSubscribeUserAgent returns params[0] from mining.subscribe (or agent/user_agent keys in object params).
func ExtractSubscribeUserAgent(params json.RawMessage) string {
	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) > 0 {
		if ua, ok := arr[0].(string); ok {
			return strings.TrimSpace(ua)
		}
		if obj, ok := arr[0].(map[string]any); ok {
			if ua := extractAgentFromMap(obj); ua != "" {
				return ua
			}
		}
	}
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		return extractAgentFromMap(obj)
	}
	return ""
}

func extractAgentFromMap(obj map[string]any) string {
	for _, k := range []string{"agent", "user_agent", "userAgent", "miner", "client"} {
		if ua, ok := obj[k].(string); ok && strings.TrimSpace(ua) != "" {
			return strings.TrimSpace(ua)
		}
	}
	return ""
}

// ExtractAuthorize extracts (wallet, worker) from either classic array or GPUpool object mining.authorize params.
func ExtractAuthorize(params json.RawMessage) (wallet, worker string, ok bool) {
	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) > 0 {
		login, isStr := arr[0].(string)
		if !isStr || strings.TrimSpace(login) == "" {
			return "", "", false
		}
		w, wk := SplitWalletWorker(login)
		return w, wk, w != ""
	}
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		rawLogin, _ := obj["wallet"].(string)
		if rawLogin == "" {
			rawLogin, _ = obj["address"].(string)
		}
		if rawLogin == "" {
			rawLogin, _ = obj["login"].(string)
		}
		if rawLogin == "" {
			return "", "", false
		}
		w, wk := SplitWalletWorker(rawLogin)
		if explicitWorker, okW := obj["worker"].(string); okW && strings.TrimSpace(explicitWorker) != "" {
			wk = strings.TrimSpace(explicitWorker)
		}
		return w, wk, w != ""
	}
	return "", "", false
}

// SplitWalletWorker splits "wallet.worker" or "wallet/worker" into (wallet, worker).
func SplitWalletWorker(login string) (wallet, worker string) {
	login = strings.TrimSpace(login)
	if login == "" {
		return "", ""
	}
	for _, sep := range []string{".", "/"} {
		if idx := strings.Index(login, sep); idx > 0 {
			return strings.TrimSpace(login[:idx]), strings.TrimSpace(login[idx+1:])
		}
	}
	return login, ""
}

// PrimaryWallet strips optional solo: prefixes and merge-mining suffixes
// (+<aux> on LuckyPool, @<coin>=<aux> on PearlHash) when checking Stratum login identity.
func PrimaryWallet(wallet string) string {
	w := strings.TrimSpace(wallet)
	if len(w) >= 5 && strings.EqualFold(w[:5], "solo:") {
		w = strings.TrimSpace(w[5:])
	}
	if idx := strings.IndexAny(w, "+@"); idx > 0 {
		w = strings.TrimSpace(w[:idx])
	}
	return w
}

// ExtractDifficulty extracts a positive float64 difficulty from mining.set_difficulty params.
func ExtractDifficulty(params json.RawMessage) (float64, bool) {
	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) > 0 {
		if f, ok := asPositiveFloat(arr[0]); ok {
			return f, true
		}
	}
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		if f, ok := asPositiveFloat(obj["difficulty"]); ok {
			return f, true
		}
	}
	return 0, false
}

// ExtractTarget extracts a 64-hex target string from mining.set_target params.
func ExtractTarget(params json.RawMessage) (string, bool) {
	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) > 0 {
		if s, ok := arr[0].(string); ok {
			if norm, valid := normalizeTargetHex(s); valid {
				return norm, true
			}
		}
	}
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		if s, ok := obj["target"].(string); ok {
			if norm, valid := normalizeTargetHex(s); valid {
				return norm, true
			}
		}
	}
	return "", false
}

// NotifyInfo contains normalized job metadata extracted from mining.notify.
type NotifyInfo struct {
	JobID         string
	CleanJobs     bool
	TargetHex     string
	Difficulty    float64
	Height        int64
	PrevBlockHash string
}

// ExtractNotify parses GPUpool object mining.notify, array-wrapped object notify,
// and classic Stratum V1 positional array mining.notify.
func ExtractNotify(params json.RawMessage) (NotifyInfo, bool) {
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		return extractNotifyObject(obj)
	}

	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) > 0 {
		// Handle 1-element array wrapping a Pearl object notification: [{"job_id": ..., "clean_jobs": true}]
		if len(arr) == 1 {
			if wrapped, ok := arr[0].(map[string]any); ok {
				return extractNotifyObject(wrapped)
			}
		}
		jobID, ok := arr[0].(string)
		if !ok || jobID == "" {
			return NotifyInfo{}, false
		}
		info := NotifyInfo{JobID: jobID}
		if len(arr) > 1 {
			if prev, ok := arr[1].(string); ok && len(prev) == 64 {
				info.PrevBlockHash = strings.ToLower(prev)
			}
		}
		// Standard Stratum V1 puts clean_jobs boolean at the end (or after job fields).
		if b, isBool := asBoolFlexible(arr[len(arr)-1]); isBool {
			info.CleanJobs = b
		} else {
			for i := len(arr) - 1; i >= 1; i-- {
				if b, isBool := arr[i].(bool); isBool {
					info.CleanJobs = b
					break
				}
			}
		}
		return info, true
	}

	return NotifyInfo{}, false
}

func extractNotifyObject(obj map[string]any) (NotifyInfo, bool) {
	jobID, _ := obj["job_id"].(string)
	if jobID == "" {
		jobID, _ = obj["id"].(string)
	}
	if jobID == "" {
		return NotifyInfo{}, false
	}
	info := NotifyInfo{JobID: jobID}
	for _, k := range []string{"clean_jobs", "clean", "cleanJobs", "clean_job"} {
		if raw, exists := obj[k]; exists {
			if b, ok := asBoolFlexible(raw); ok {
				info.CleanJobs = b
				break
			}
		}
	}
	if tgt, ok := obj["target"].(string); ok {
		if norm, valid := normalizeTargetHex(tgt); valid {
			info.TargetHex = norm
		}
	}
	if d, ok := asPositiveFloat(obj["difficulty"]); ok {
		info.Difficulty = d
	}
	for _, hk := range []string{"height", "block_height", "blockHeight"} {
		if h, ok := asPositiveFloat(obj[hk]); ok {
			info.Height = int64(h)
			break
		}
	}
	if prev, ok := obj["previousblockhash"].(string); ok && len(prev) == 64 {
		info.PrevBlockHash = strings.ToLower(prev)
	} else if prev, ok := obj["prevhash"].(string); ok && len(prev) == 64 {
		info.PrevBlockHash = strings.ToLower(prev)
	} else if hdr, ok := obj["header"].(string); ok && len(hdr) >= 72 {
		// Pearl's 76-byte incomplete header layout: version(4B = 8 hex) || prevBlockHash(32B = 64 hex) || merkle(32B) || time(4B) || bits(4B).
		info.PrevBlockHash = strings.ToLower(hdr[8:72])
	}
	return info, true
}

func asBoolFlexible(v any) (bool, bool) {
	switch b := v.(type) {
	case bool:
		return b, true
	case float64:
		return b != 0, true
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true", "1", "yes":
			return true, true
		case "false", "0", "no":
			return false, true
		}
	}
	return false, false
}

// SubmitInfo contains normalized fields from mining.submit for stale & duplicate detection.
type SubmitInfo struct {
	JobID      string
	Wallet     string
	Worker     string
	ShareHash  [32]byte
}

// ExtractSubmit parses GPUpool object, 2-arg, 3-arg, and 5+-arg Stratum V1 mining.submit params.
func ExtractSubmit(params json.RawMessage) (SubmitInfo, bool) {
	var obj map[string]any
	if err := json.Unmarshal(params, &obj); err == nil {
		jobID, _ := obj["job_id"].(string)
		if jobID == "" {
			jobID, _ = obj["job"].(string)
		}
		if jobID == "" {
			return SubmitInfo{}, false
		}
		info := SubmitInfo{JobID: jobID}
		if login, ok := obj["wallet"].(string); ok && login != "" {
			info.Wallet, info.Worker = SplitWalletWorker(login)
		} else if login, ok := obj["worker"].(string); ok && login != "" {
			if looksLikeWalletLogin(login) {
				info.Wallet, info.Worker = SplitWalletWorker(login)
			} else {
				info.Worker = strings.TrimSpace(login)
			}
		}
		// Fingerprint over job_id + proof/nonce fields so duplicate proofs on the same job match identically.
		h := sha256.New()
		h.Write([]byte(jobID))
		for _, k := range []string{"plain_proof", "proof", "nonce", "extranonce2", "ntime", "header_hash", "mix_hash"} {
			if v, exists := obj[k]; exists && v != nil {
				h.Write([]byte("|"))
				h.Write([]byte(k))
				h.Write([]byte("="))
				fmt.Fprint(h, v)
			}
		}
		copy(info.ShareHash[:], h.Sum(nil))
		return info, true
	}

	var arr []any
	if err := json.Unmarshal(params, &arr); err == nil && len(arr) >= 2 {
		info := SubmitInfo{}
		var payloadStart int
		if len(arr) == 2 {
			// GPUpool 2-element positional form: [job_id, plain_proof]
			jobID, ok := arr[0].(string)
			if !ok || jobID == "" {
				return SubmitInfo{}, false
			}
			info.JobID = jobID
			payloadStart = 1
		} else {
			// Standard 3-arg [worker, job_id, proof/nonce] or 5-arg [worker, job_id, extranonce2, ntime, nonce]
			login, _ := arr[0].(string)
			jobID, ok := arr[1].(string)
			if !ok || jobID == "" {
				return SubmitInfo{}, false
			}
			info.JobID = jobID
			if looksLikeWalletLogin(login) {
				info.Wallet, info.Worker = SplitWalletWorker(login)
			} else {
				info.Worker = strings.TrimSpace(login)
			}
			payloadStart = 2
		}
		h := sha256.New()
		h.Write([]byte(info.JobID))
		for i := payloadStart; i < len(arr); i++ {
			h.Write([]byte("|"))
			fmt.Fprint(h, arr[i])
		}
		copy(info.ShareHash[:], h.Sum(nil))
		return info, true
	}

	return SubmitInfo{}, false
}

// TargetToDifficultyAndWork computes exact Pearl difficulty and share work from a 64-hex 256-bit target.
// Matches GPUpool.org: difficulty = DIFF1 / target; work = floor(2^256 / (target + 1)).
func TargetToDifficultyAndWork(targetHex string) (float64, *big.Int, error) {
	norm, ok := normalizeTargetHex(targetHex)
	if !ok {
		return 0, nil, fmt.Errorf("invalid target hex %q", targetHex)
	}
	targetInt, ok := new(big.Int).SetString(norm, 16)
	if !ok || targetInt.Sign() <= 0 {
		return 0, nil, fmt.Errorf("non-positive target %q", targetHex)
	}

	denom := new(big.Int).Add(targetInt, big.NewInt(1))
	work := new(big.Int).Div(twoPow256Int, denom)

	targetFlt := new(big.Float).SetPrec(256).SetInt(targetInt)
	diffFlt := new(big.Float).SetPrec(256).Quo(diff1Float, targetFlt)
	diff, _ := diffFlt.Float64()
	if math.IsNaN(diff) || math.IsInf(diff, 0) || diff < 0 {
		diff = 0
	}
	return diff, work, nil
}

// DifficultyToWork converts a scalar pool difficulty into expected integer hashes (work = floor(diff * 2^256 / DIFF1)).
func DifficultyToWork(diff float64) *big.Int {
	if diff <= 0 || math.IsNaN(diff) || math.IsInf(diff, 0) {
		return big.NewInt(0)
	}
	df := new(big.Float).SetPrec(256).SetFloat64(diff)
	wf := new(big.Float).SetPrec(256).Mul(df, workPerDiff1)
	work, _ := wf.Int(nil)
	if work == nil || work.Sign() < 0 {
		return big.NewInt(0)
	}
	return work
}

func normalizeTargetHex(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	if len(s) == 0 || len(s) > 64 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", false
		}
	}
	if len(s) < 64 {
		s = strings.Repeat("0", 64-len(s)) + s
	}
	return strings.ToLower(s), true
}

func asPositiveFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if n > 0 && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n, true
		}
	case json.Number:
		if f, err := n.Float64(); err == nil && f > 0 && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func looksLikeWalletLogin(s string) bool {
	base, _ := SplitWalletWorker(s)
	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "prl1") && len(base) >= 14 {
		return true
	}
	if strings.HasPrefix(base, "P") && len(base) >= 25 && len(base) <= 50 {
		return true
	}
	return false
}
