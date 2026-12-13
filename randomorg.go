package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

var errLimited = errors.New("rate limit reached")

// randomOrg calls RANDOM.ORG one request at a time, within a daily cap.
type randomOrg struct {
	url, key string
	http     *http.Client
	perDay   int

	mu          sync.Mutex
	used        int
	reset, next time.Time
}

func newRandomOrg(url, key string) *randomOrg {
	return &randomOrg{url: url, key: key, perDay: 500, http: &http.Client{Timeout: 10 * time.Second}}
}

func (r *randomOrg) integers(ctx context.Context, n, min, max int32) ([]int32, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if now.After(r.reset) {
		r.used, r.reset = 0, now.Add(24*time.Hour)
	}
	if now.Before(r.next) || r.used >= r.perDay {
		return nil, errLimited
	}
	r.used++
	r.next = now.Add(time.Second)

	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "generateIntegers",
		"params": map[string]any{"apiKey": r.key, "n": n, "min": min, "max": max},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("random.org: %s", resp.Status)
	}
	var out struct {
		Result *struct {
			Random        struct{ Data []int32 }
			AdvisoryDelay int
		}
		Error *struct {
			Code    int
			Message string
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return nil, fmt.Errorf("random.org: %w", err)
	}
	if out.Error != nil {
		return nil, fmt.Errorf("random.org error %d: %s", out.Error.Code, out.Error.Message)
	}
	if out.Result == nil || len(out.Result.Random.Data) != int(n) {
		return nil, errors.New("random.org: unexpected response")
	}
	if d := time.Duration(out.Result.AdvisoryDelay) * time.Millisecond; d > time.Second {
		r.next = time.Now().Add(d)
	}
	return out.Result.Random.Data, nil
}
