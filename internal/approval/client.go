package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is used by scopelock-gateway to submit permission proposals to the
// out-of-process trusted approval server and wait for human decisions.
//
// The gateway authenticates with GatewaySecret, which grants submit/wait
// access ONLY — never human approval privileges.
type Client struct {
	BaseURL       string
	GatewaySecret string
	HTTPClient    *http.Client
}

// NewClient constructs a gateway-to-approval HTTP client.
func NewClient(baseURL, gatewaySecret string) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("approval client: base URL is required")
	}
	if strings.TrimSpace(gatewaySecret) == "" {
		return nil, errors.New("approval client: gateway secret is required")
	}
	return &Client{
		BaseURL:       baseURL,
		GatewaySecret: gatewaySecret,
		HTTPClient: &http.Client{
			Timeout: MaxProposalTTL + 15*time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// SubmitResponse is returned by POST /api/v1/proposals.
type SubmitResponse struct {
	Proposal    Proposal `json:"proposal"`
	ApprovalURL string   `json:"approval_url"`
}

// WaitResponse is returned by POST /api/v1/proposals/{id}/wait.
type WaitResponse struct {
	Status   string       `json:"status"`
	Reason   string       `json:"reason,omitempty"`
	Proposal Proposal     `json:"proposal"`
	Grant    *IssuedGrant `json:"grant,omitempty"`
}

type apiErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

// APIError represents a structured error from the approval server.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Message
}

// Submit sends an untrusted proposal to the trusted approval server for
// deterministic validation and queueing.
func (c *Client) Submit(ctx context.Context, in ProposalInput) (SubmitResponse, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return SubmitResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/proposals", bytes.NewReader(body))
	if err != nil {
		return SubmitResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.GatewaySecret)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return SubmitResponse{}, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return SubmitResponse{}, err
	}
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return SubmitResponse{}, parseAPIError(resp.StatusCode, raw)
	}
	var out SubmitResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return SubmitResponse{}, fmt.Errorf("approval client: decode submit response: %w", err)
	}
	return out, nil
}

// WaitAndConsume waits for the human operator's decision and, if approved,
// receives the single-use signed Biscuit grant.
func (c *Client) WaitAndConsume(ctx context.Context, proposalID string) (WaitResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/proposals/"+proposalID+"/wait", nil)
	if err != nil {
		return WaitResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.GatewaySecret)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return WaitResponse{}, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return WaitResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return WaitResponse{}, parseAPIError(resp.StatusCode, raw)
	}
	var out WaitResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return WaitResponse{}, fmt.Errorf("approval client: decode wait response: %w", err)
	}
	return out, nil
}

// WithdrawResponse is returned by POST /api/v1/proposals/{id}/withdraw.
type WithdrawResponse struct {
	Proposal Proposal `json:"proposal"`
}

// ActiveMissionResponse is returned by GET /api/v1/active-mission.
type ActiveMissionResponse struct {
	Active bool         `json:"active"`
	Grant  *IssuedGrant `json:"grant,omitempty"`
}

// Withdraw cancels a pending proposal (or revokes a racing approval) on the
// trusted approval server.
func (c *Client) Withdraw(ctx context.Context, proposalID, reason string) (Proposal, error) {
	var body []byte
	if strings.TrimSpace(reason) != "" {
		var err error
		body, err = json.Marshal(map[string]string{"reason": reason})
		if err != nil {
			return Proposal{}, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/proposals/"+proposalID+"/withdraw", bytes.NewReader(body))
	if err != nil {
		return Proposal{}, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+c.GatewaySecret)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return Proposal{}, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return Proposal{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return Proposal{}, parseAPIError(resp.StatusCode, raw)
	}
	var out WithdrawResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return Proposal{}, fmt.Errorf("approval client: decode withdraw response: %w", err)
	}
	return out.Proposal, nil
}

// ActiveMission fetches the currently active human-approved mission Biscuit
// from the trusted approval server, if one is active and not revoked/expired.
func (c *Client) ActiveMission(ctx context.Context) (*IssuedGrant, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/active-mission", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.GatewaySecret)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp.StatusCode, raw)
	}
	var out ActiveMissionResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("approval client: decode active mission: %w", err)
	}
	if !out.Active || out.Grant == nil {
		return nil, nil
	}
	return out.Grant, nil
}

func parseAPIError(status int, raw []byte) error {
	var ae apiErrorResponse
	if err := json.Unmarshal(raw, &ae); err == nil && ae.Error != "" {
		return &APIError{StatusCode: status, Code: ae.Code, Message: ae.Error}
	}
	return &APIError{StatusCode: status, Message: strings.TrimSpace(string(raw))}
}
