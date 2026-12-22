package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/iqbal-mekari/mobile-hardening-kit/mhk-bulwark/internal/model"
)

const maxSSELine = 64 << 10

// Events reads the job SSE stream and returns at most max events with a
// sequence greater than after. It stops at max, end of stream, or the window
// (reaching the window is normal, not an error). Sequences must be strictly
// increasing; anything else is an invalid response.
func (c *Client) Events(ctx context.Context, id string, after uint64, max int, window time.Duration) ([]model.JobEvent, error) {
	p, err := idPath("/jobs", id, "/events")
	if err != nil {
		return nil, err
	}
	if max <= 0 || max > 500 {
		max = 100
	}
	if window <= 0 || window > 60*time.Second {
		window = 3 * time.Second
	}
	wctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	hdr := http.Header{}
	if after > 0 {
		hdr.Set("Last-Event-ID", strconv.FormatUint(after, 10))
	}
	resp, err := c.send(wctx, http.MethodGet, p, nil, nil, "text/event-stream", hdr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil, nil
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, apiError(resp)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), maxSSELine)
	var out []model.JobEvent
	last := after
	var data []string
	flush := func() error {
		if len(data) == 0 {
			return nil
		}
		raw := strings.Join(data, "\n")
		data = nil
		var ev model.JobEvent
		if err := json.Unmarshal([]byte(raw), &ev); err != nil || ev.JobID != id || ev.Sequence == 0 {
			return fmt.Errorf("%w: job event", ErrInvalidResponse)
		}
		if ev.Sequence <= last {
			if ev.Sequence <= after {
				return nil // replay of already-seen history
			}
			return fmt.Errorf("%w: non-monotonic event sequence", ErrInvalidResponse)
		}
		if ev.State != "" && !validJobState(ev.State) {
			return fmt.Errorf("%w: event state", ErrInvalidResponse)
		}
		last = ev.Sequence
		out = append(out, ev)
		return nil
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if err := flush(); err != nil {
				return out, err
			}
			if len(out) >= max {
				return out, nil
			}
		case strings.HasPrefix(line, ":"), strings.HasPrefix(line, "id:"), strings.HasPrefix(line, "event:"), strings.HasPrefix(line, "retry:"):
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			if len(data) > 64 {
				return out, fmt.Errorf("%w: oversized event", ErrInvalidResponse)
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(wctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return out, nil // window elapsed
		}
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, fmt.Errorf("%w: event stream", ErrInvalidResponse)
	}
	if err := flush(); err != nil {
		return out, err
	}
	return out, nil
}
