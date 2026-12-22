package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxJSONBytes = 16 << 20
	maxRawBytes  = 32 << 20
	apiPrefix    = "/api/v1"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// ValidID reports whether s is an acceptable service identifier. IDs are the
// only values interpolated into request paths.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// ParseLoopbackURL accepts only http://127.0.0.1:PORT with no userinfo, path,
// query or fragment, and returns the canonical base URL.
func ParseLoopbackURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 64 {
		return nil, errors.New("service URL is not an exact loopback address")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" ||
		(u.Path != "" && u.Path != "/") || u.Hostname() != "127.0.0.1" {
		return nil, errors.New("service URL is not an exact loopback address")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return nil, errors.New("service URL has an invalid port")
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", u.Port())}, nil
}

// Client talks to one loopback service. A Client is either an agent client
// (bearer credential) or an operator client (cookie session + CSRF); the two
// are never combined because the service rejects cookie+bearer requests.
type Client struct {
	base   *url.URL
	origin string
	token  string
	hc     *http.Client
	mu     sync.Mutex
	csrf   string
}

// New creates an agent client authenticated with a bearer credential.
func New(baseURL, bearer string) (*Client, error) {
	if bearer == "" || strings.ContainsAny(bearer, " \r\n\t") {
		return nil, errors.New("agent credential is empty or malformed")
	}
	return newClient(baseURL, bearer, false)
}

// NewOperator creates an unauthenticated client that becomes an operator
// session only after Bootstrap.
func NewOperator(baseURL string) (*Client, error) { return newClient(baseURL, "", true) }

func newClient(baseURL, token string, jar bool) (*Client, error) {
	base, err := ParseLoopbackURL(baseURL)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy: nil, // never route loopback credentials through an environment proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil || host != "127.0.0.1" {
				return nil, errors.New("refusing non-loopback dial")
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
		MaxIdleConns:           2,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  60 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	hc := &http.Client{
		Transport: tr,
		// A redirect could forward credentials; the API never redirects.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if jar {
		j, err := cookiejar.New(nil)
		if err != nil {
			return nil, errors.New("cookie store unavailable")
		}
		hc.Jar = j
	}
	return &Client{base: base, origin: base.String(), token: token, hc: hc}, nil
}

// BaseURL returns the validated loopback base URL (no credentials).
func (c *Client) BaseURL() string { return c.base.String() }

// Close releases idle connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

func (c *Client) send(ctx context.Context, method, p string, q url.Values, in any, accept string, extra http.Header) (*http.Response, error) {
	u := *c.base
	u.Path = p
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, Usage("request could not be encoded")
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, Usage("request could not be built")
	}
	req.Header.Set("Accept", accept)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", c.origin)
		c.mu.Lock()
		csrf := c.csrf
		c.mu.Unlock()
		if csrf != "" {
			req.Header.Set("X-Bulwark-CSRF", csrf)
		}
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w", ErrUnreachable)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: unexpected redirect", ErrInvalidResponse)
	}
	return resp, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: truncated body", ErrInvalidResponse)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%w: response exceeds bound", ErrInvalidResponse)
	}
	return b, nil
}

func apiError(resp *http.Response) error {
	b, err := readLimited(resp.Body, 128<<10)
	if err != nil {
		return fmt.Errorf("%w: error response exceeds 128 KiB", ErrInvalidResponse)
	}
	var env struct {
		Error struct {
			Code    string         `json:"code"`
			Message string         `json:"message"`
			Details map[string]any `json:"details"`
		} `json:"error"`
	}
	e := &APIError{Status: resp.StatusCode, Code: "http_" + strconv.Itoa(resp.StatusCode), Message: "request failed"}
	if json.Unmarshal(b, &env) == nil && env.Error.Code != "" {
		e.Code, e.Message, e.Details = env.Error.Code, env.Error.Message, env.Error.Details
	}
	return e
}

func (c *Client) do(ctx context.Context, method, p string, q url.Values, in, out any) error {
	resp, err := c.send(ctx, method, p, q, in, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return apiError(resp)
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	b, err := readLimited(resp.Body, maxJSONBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%w: malformed JSON", ErrInvalidResponse)
	}
	return nil
}

func (c *Client) raw(ctx context.Context, p string, q url.Values, accept string) ([]byte, error) {
	resp, err := c.send(ctx, http.MethodGet, p, q, nil, accept, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, apiError(resp)
	}
	wantType := accept
	if mediaType, _, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Type")); parseErr != nil || mediaType != wantType {
		return nil, fmt.Errorf("%w: unexpected export content type", ErrInvalidResponse)
	}
	return readLimited(resp.Body, maxRawBytes)
}

func idPath(parts ...string) (string, error) {
	// parts alternate literal segments and IDs: literals start with "/".
	var sb strings.Builder
	sb.WriteString(apiPrefix)
	for _, p := range parts {
		if strings.HasPrefix(p, "/") {
			sb.WriteString(p)
			continue
		}
		if !ValidID(p) {
			return "", Usage("invalid identifier")
		}
		sb.WriteString("/" + url.PathEscape(p))
	}
	return sb.String(), nil
}

func pageQuery(cursor string, limit int) (url.Values, error) {
	if limit < 0 || limit > 200 || len(cursor) > 1024 {
		return nil, Usage("invalid page request")
	}
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return q, nil
}

// Bootstrap redeems the one-use bootstrap secret for an operator session.
// It is only reachable by a process that owns the service (the secret never
// leaves the owner). The secret is not retained.
func (c *Client) Bootstrap(ctx context.Context, secret string) error {
	if c.token != "" {
		return Usage("bootstrap requires an operator client")
	}
	if secret == "" {
		return Usage("bootstrap secret is empty")
	}
	var out struct {
		CSRF string `json:"csrf_token"`
	}
	if err := c.do(ctx, http.MethodPost, apiPrefix+"/bootstrap", nil, map[string]string{"secret": secret}, &out); err != nil {
		return err
	}
	if out.CSRF == "" {
		return fmt.Errorf("%w: missing CSRF token", ErrInvalidResponse)
	}
	c.mu.Lock()
	c.csrf = out.CSRF
	c.mu.Unlock()
	return nil
}
