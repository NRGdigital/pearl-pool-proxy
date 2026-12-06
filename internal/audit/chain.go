package audit

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ChainTracker periodically polls Pearl Observer's public REST API to keep live network difficulty
// updated for won-pearl detection and cross-check indexed blocks won by expected_wallet.
type ChainTracker struct {
	apiBase        string
	expectedWallet string
	interval       time.Duration
	client         *http.Client
	state          *State
	logger         *log.Logger
}

// NewChainTracker constructs a background Pearl Observer chain tracker.
func NewChainTracker(apiBase, expectedWallet string, interval time.Duration, state *State, logger *log.Logger) *ChainTracker {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}
	return &ChainTracker{
		apiBase:        strings.TrimRight(strings.TrimSpace(apiBase), "/"),
		expectedWallet: strings.TrimSpace(expectedWallet),
		interval:       interval,
		client:         &http.Client{Timeout: 8 * time.Second},
		state:          state,
		logger:         logger,
	}
}

// Run polls Pearl Observer until ctx is canceled.
func (c *ChainTracker) Run(ctx context.Context) {
	if c.apiBase == "" {
		return
	}
	c.PollOnce(ctx)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.PollOnce(ctx)
		}
	}
}

// PollOnce refreshes network difficulty from /api/state and checks /api/address/<wallet> for newly indexed won blocks.
func (c *ChainTracker) PollOnce(ctx context.Context) {
	c.pollState(ctx)
	c.pollWalletBlocks(ctx)
}

func (c *ChainTracker) pollState(ctx context.Context) {
	body, err := c.httpGet(ctx, c.apiBase+"/api/state")
	if err != nil {
		return
	}
	var snap struct {
		Sim    bool `json:"sim"`
		Recent []struct {
			Height     int64   `json:"height"`
			Hash       string  `json:"hash"`
			Difficulty float64 `json:"difficulty"`
		} `json:"recent"`
	}
	if err := json.Unmarshal(body, &snap); err != nil || snap.Sim || len(snap.Recent) == 0 {
		return
	}
	if snap.Recent[0].Difficulty > 0 {
		c.state.SetNetworkDifficulty(snap.Recent[0].Difficulty)
	}
}

func (c *ChainTracker) pollWalletBlocks(ctx context.Context) {
	if c.expectedWallet == "" {
		return
	}
	endpoint := c.apiBase + "/api/address/" + url.PathEscape(c.expectedWallet) + "?page=0"
	body, err := c.httpGet(ctx, endpoint)
	if err != nil {
		return
	}
	var walletResp struct {
		Error string `json:"error"`
		Rows  []struct {
			ID     string  `json:"id"`
			Time   int64   `json:"time"`
			Height int64   `json:"height"`
			Amount float64 `json:"amount"`
			Net    float64 `json:"net"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(body, &walletResp); err != nil || walletResp.Error != "" {
		return
	}
	startedUnix := c.state.StartedAt().Unix()
	for _, row := range walletResp.Rows {
		if row.Height <= 0 || row.Time < startedUnix {
			continue
		}
		// Inspect the containing pearl to confirm whether this tx is the coinbase payout (block won directly by wallet).
		detailBody, err := c.httpGet(ctx, c.apiBase+"/api/pearl/"+url.PathEscape(formatInt64(row.Height))+"?page=0")
		if err != nil {
			continue
		}
		var detail struct {
			P struct {
				Height int64  `json:"height"`
				Hash   string `json:"hash"`
				Time   int64  `json:"time"`
			} `json:"p"`
			Rows []struct {
				ID string `json:"id"`
			} `json:"rows"`
		}
		if err := json.Unmarshal(detailBody, &detail); err != nil || detail.P.Height <= 0 || len(detail.Rows) == 0 {
			continue
		}
		// Position 0 in a Pearl block is always the coinbase transaction.
		if strings.EqualFold(detail.Rows[0].ID, row.ID) {
			c.state.RecordPearlWon(detail.P.Height, detail.P.Hash, "", "chain_indexed", 0, time.Unix(detail.P.Time, 0).UTC())
		}
	}
}

func (c *ChainTracker) httpGet(ctx context.Context, target string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, io.EOF
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512*1024))
}

func formatInt64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
