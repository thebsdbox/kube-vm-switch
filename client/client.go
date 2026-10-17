// Package client implements the Unix HTTP JSON control protocol.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"kube-vm-switch/api"
)

const maxResponseBytes = 1024 * 1024

// Client is safe for concurrent use. Requests use only the supplied Unix socket,
// never proxies or TCP, and have a ten-second total timeout.
type Client struct {
	http *http.Client
}

// Error is a non-success HTTP response from the control service.
type Error struct {
	StatusCode int
	Message    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("control service: HTTP %d: %s", e.StatusCode, e.Message)
}

func New(socket string) *Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
	}
	return &Client{http: &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// Close releases idle connections. It does not cancel in-flight requests.
func (c *Client) Close() { c.http.CloseIdleConnections() }

func (c *Client) Register(ctx context.Context, port api.Port) (api.Port, error) {
	var registered api.Port
	err := c.request(ctx, http.MethodPost, "/v1/ports", port, &registered, http.StatusOK)
	return registered, err
}

func (c *Client) Remove(ctx context.Context, id string) error {
	return c.request(ctx, http.MethodDelete, "/v1/ports/"+url.PathEscape(id), nil, nil, http.StatusNoContent)
}

func (c *Client) List(ctx context.Context) ([]api.Port, error) {
	var ports []api.Port
	err := c.request(ctx, http.MethodGet, "/v1/ports", nil, &ports, http.StatusOK)
	return ports, err
}

func (c *Client) request(ctx context.Context, method, path string, input, output any, status int) error {
	var body io.Reader
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("control request: %w", err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read control response: %w", err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("control response exceeds %d bytes", maxResponseBytes)
	}
	if response.StatusCode != status {
		var serverError api.Error
		if json.Unmarshal(data, &serverError) != nil || serverError.Error == "" {
			serverError.Error = http.StatusText(response.StatusCode)
		}
		return &Error{StatusCode: response.StatusCode, Message: serverError.Error}
	}
	if output == nil {
		if len(data) != 0 {
			return fmt.Errorf("unexpected body in empty control response")
		}
		return nil
	}
	if err := json.Unmarshal(data, output); err != nil {
		return fmt.Errorf("decode control response: %w", err)
	}
	return nil
}
