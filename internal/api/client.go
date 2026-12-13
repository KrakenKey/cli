package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Client handles HTTP communication with the KrakenKey API.
type Client struct {
	baseURL    string
	apiKey     string
	httpClient *http.Client
	userAgent  string
}

// NewClient creates a new API client.
// version, goos, and goarch are used to build the User-Agent header.
func NewClient(baseURL, apiKey, version, goos, goarch string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		userAgent: fmt.Sprintf("krakenkey-cli/%s (%s/%s)", version, goos, goarch),
	}
}

// do executes an HTTP request and decodes the JSON response into out.
// If out is nil the response body is discarded. A non-2xx status code is
// decoded as an APIError and mapped to a typed error where appropriate.
func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	_, err := c.doDated(ctx, method, path, body, out)
	return err
}

// doDated is do that also returns the response's Date header, the server's
// clock at the time of the response (zero when absent or unreadable).
func (c *Client) doDated(ctx context.Context, method, path string, body any, out any) (time.Time, error) {
	var reqBody io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return time.Time{}, fmt.Errorf("marshal request body: %w", err)
		}
		reqBody = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reqBody)
	if err != nil {
		return time.Time{}, &ErrNetwork{Message: fmt.Sprintf("build request: %s", err)}
	}
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return time.Time{}, &ErrNetwork{Message: fmt.Sprintf("request failed: %s", err)}
	}
	defer func() { _ = resp.Body.Close() }()

	respData, err := io.ReadAll(resp.Body)
	if err != nil {
		return time.Time{}, &ErrNetwork{Message: fmt.Sprintf("read response body: %s", err)}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr APIError
		if jsonErr := json.Unmarshal(respData, &apiErr); jsonErr != nil {
			apiErr = APIError{StatusCode: resp.StatusCode, Message: string(respData)}
		}
		apiErr.StatusCode = resp.StatusCode
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return time.Time{}, &ErrAuth{Message: apiErr.Message}
		case http.StatusNotFound:
			return time.Time{}, &ErrNotFound{Message: apiErr.Message}
		case http.StatusTooManyRequests:
			return time.Time{}, &ErrRateLimit{
				Message:    apiErr.Message,
				RetryAfter: resp.Header.Get("Retry-After"),
			}
		default:
			return time.Time{}, &apiErr
		}
	}

	serverTime, _ := http.ParseTime(resp.Header.Get("Date"))
	if out != nil && len(respData) > 0 {
		if err := json.Unmarshal(respData, out); err != nil {
			return serverTime, fmt.Errorf("decode response: %w", err)
		}
	}
	return serverTime, nil
}

// Domain methods

func (c *Client) CreateDomain(ctx context.Context, hostname string) (*Domain, error) {
	body := map[string]string{"hostname": hostname}
	var d Domain
	if err := c.do(ctx, http.MethodPost, "/domains", body, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (c *Client) ListDomains(ctx context.Context) ([]Domain, error) {
	var domains []Domain
	if err := c.do(ctx, http.MethodGet, "/domains", nil, &domains); err != nil {
		return nil, err
	}
	return domains, nil
}

func (c *Client) GetDomain(ctx context.Context, id string) (*Domain, error) {
	var d Domain
	if err := c.do(ctx, http.MethodGet, "/domains/"+url.PathEscape(id), nil, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (c *Client) VerifyDomain(ctx context.Context, id string) (*Domain, error) {
	var d Domain
	if err := c.do(ctx, http.MethodPost, "/domains/"+url.PathEscape(id)+"/verify", nil, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (c *Client) DeleteDomain(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/domains/"+url.PathEscape(id), nil, nil)
}

// Certificate methods

func (c *Client) CreateCert(ctx context.Context, csrPem string) (*CertResponse, error) {
	body := map[string]string{"csrPem": csrPem}
	var cr CertResponse
	if err := c.do(ctx, http.MethodPost, "/certs/tls", body, &cr); err != nil {
		return nil, err
	}
	return &cr, nil
}

func (c *Client) ListCerts(ctx context.Context, status string) ([]TlsCert, error) {
	path := "/certs/tls"
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	var certs []TlsCert
	if err := c.do(ctx, http.MethodGet, path, nil, &certs); err != nil {
		return nil, err
	}
	return certs, nil
}

func (c *Client) GetCert(ctx context.Context, id int) (*TlsCert, error) {
	var cert TlsCert
	if err := c.do(ctx, http.MethodGet, "/certs/tls/"+strconv.Itoa(id), nil, &cert); err != nil {
		return nil, err
	}
	return &cert, nil
}

func (c *Client) GetCertDetails(ctx context.Context, id int) (*TlsCertDetails, error) {
	var details TlsCertDetails
	if err := c.do(ctx, http.MethodGet, "/certs/tls/"+strconv.Itoa(id)+"/details", nil, &details); err != nil {
		return nil, err
	}
	return &details, nil
}

func (c *Client) GetCertChain(ctx context.Context, id int) (*TlsCertChainInfo, error) {
	var chain TlsCertChainInfo
	if err := c.do(ctx, http.MethodGet, "/certs/tls/"+strconv.Itoa(id)+"/chain", nil, &chain); err != nil {
		return nil, err
	}
	return &chain, nil
}

func (c *Client) UpdateCert(ctx context.Context, id int, autoRenew *bool) (*TlsCert, error) {
	body := map[string]any{"autoRenew": autoRenew}
	var cert TlsCert
	if err := c.do(ctx, http.MethodPatch, "/certs/tls/"+strconv.Itoa(id), body, &cert); err != nil {
		return nil, err
	}
	return &cert, nil
}

// RenewCert triggers renewal of a certificate. With ifDue the API only renews
// when the certificate is inside the plan's renewal window and otherwise
// answers with skipped=true. Any 2xx status is success; callers branch on
// RenewResponse.WasSkipped, not on the status code.
//
// A non-empty csrPem is sent as the request body: the API renews with that
// CSR (usually for a new private key) and stores it in place of the old one.
// Its names must match the certificate's. The API does not store it when
// ifDue skips the renewal.
func (c *Client) RenewCert(ctx context.Context, id int, ifDue bool, csrPem string) (*RenewResponse, error) {
	path := "/certs/tls/" + strconv.Itoa(id) + "/renew"
	if ifDue {
		path += "?ifDue=true"
	}
	var body any
	if csrPem != "" {
		body = map[string]string{"csrPem": csrPem}
	}
	var rr RenewResponse
	serverTime, err := c.doDated(ctx, http.MethodPost, path, body, &rr)
	if err != nil {
		return nil, err
	}
	rr.ServerTime = serverTime
	return &rr, nil
}

func (c *Client) RevokeCert(ctx context.Context, id int, reason *int) (*CertResponse, error) {
	var body any
	if reason != nil {
		body = map[string]int{"reason": *reason}
	}
	var cr CertResponse
	if err := c.do(ctx, http.MethodPost, "/certs/tls/"+strconv.Itoa(id)+"/revoke", body, &cr); err != nil {
		return nil, err
	}
	return &cr, nil
}

// RetryCert retries a failed issuance, or renews again a certificate whose
// last renewal failed (it stays issued with renewalFailedAt set).
func (c *Client) RetryCert(ctx context.Context, id int) (*CertResponse, error) {
	var cr CertResponse
	serverTime, err := c.doDated(ctx, http.MethodPost, "/certs/tls/"+strconv.Itoa(id)+"/retry", nil, &cr)
	if err != nil {
		return nil, err
	}
	cr.ServerTime = serverTime
	return &cr, nil
}

func (c *Client) DeleteCert(ctx context.Context, id int) error {
	return c.do(ctx, http.MethodDelete, "/certs/tls/"+strconv.Itoa(id), nil, nil)
}

// Auth methods

func (c *Client) GetProfile(ctx context.Context) (*UserProfile, error) {
	var p UserProfile
	if err := c.do(ctx, http.MethodGet, "/auth/profile", nil, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

func (c *Client) ListAPIKeys(ctx context.Context) ([]APIKey, error) {
	var keys []APIKey
	if err := c.do(ctx, http.MethodGet, "/auth/api-keys", nil, &keys); err != nil {
		return nil, err
	}
	return keys, nil
}

func (c *Client) CreateAPIKey(ctx context.Context, name string, expiresAt *string) (*CreateAPIKeyResponse, error) {
	body := map[string]any{"name": name}
	if expiresAt != nil {
		body["expiresAt"] = *expiresAt
	}
	var resp CreateAPIKeyResponse
	if err := c.do(ctx, http.MethodPost, "/auth/api-keys", body, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) DeleteAPIKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/auth/api-keys/"+url.PathEscape(id), nil, nil)
}

// Endpoint methods

func (c *Client) CreateEndpoint(ctx context.Context, host string, port int, sni, label *string, probeIds []string) (*Endpoint, error) {
	body := map[string]any{"host": host, "port": port}
	if sni != nil {
		body["sni"] = *sni
	}
	if label != nil {
		body["label"] = *label
	}
	if len(probeIds) > 0 {
		body["probeIds"] = probeIds
	}
	var ep Endpoint
	if err := c.do(ctx, http.MethodPost, "/endpoints", body, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

func (c *Client) ListUserProbes(ctx context.Context) ([]Probe, error) {
	var probes []Probe
	if err := c.do(ctx, http.MethodGet, "/endpoints/probes/mine", nil, &probes); err != nil {
		return nil, err
	}
	return probes, nil
}

func (c *Client) ListEndpoints(ctx context.Context) ([]Endpoint, error) {
	var endpoints []Endpoint
	if err := c.do(ctx, http.MethodGet, "/endpoints", nil, &endpoints); err != nil {
		return nil, err
	}
	return endpoints, nil
}

func (c *Client) GetEndpoint(ctx context.Context, id string) (*Endpoint, error) {
	var ep Endpoint
	if err := c.do(ctx, http.MethodGet, "/endpoints/"+url.PathEscape(id), nil, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

func (c *Client) UpdateEndpoint(ctx context.Context, id string, updates map[string]any) (*Endpoint, error) {
	var ep Endpoint
	if err := c.do(ctx, http.MethodPatch, "/endpoints/"+url.PathEscape(id), updates, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

func (c *Client) DeleteEndpoint(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/endpoints/"+url.PathEscape(id), nil, nil)
}

func (c *Client) AddEndpointRegion(ctx context.Context, id, region string) (*EndpointHostedRegion, error) {
	body := map[string]string{"region": region}
	var ehr EndpointHostedRegion
	if err := c.do(ctx, http.MethodPost, "/endpoints/"+url.PathEscape(id)+"/regions", body, &ehr); err != nil {
		return nil, err
	}
	return &ehr, nil
}

func (c *Client) RemoveEndpointRegion(ctx context.Context, id, region string) error {
	return c.do(ctx, http.MethodDelete, "/endpoints/"+url.PathEscape(id)+"/regions/"+url.PathEscape(region), nil, nil)
}

func (c *Client) AssignProbes(ctx context.Context, id string, probeIds []string) ([]EndpointProbeAssignment, error) {
	body := map[string]any{"probeIds": probeIds}
	var assignments []EndpointProbeAssignment
	if err := c.do(ctx, http.MethodPost, "/endpoints/"+url.PathEscape(id)+"/probes", body, &assignments); err != nil {
		return nil, err
	}
	return assignments, nil
}

func (c *Client) UnassignProbe(ctx context.Context, endpointID, probeID string) error {
	return c.do(ctx, http.MethodDelete, "/endpoints/"+url.PathEscape(endpointID)+"/probes/"+url.PathEscape(probeID), nil, nil)
}

func (c *Client) RequestScan(ctx context.Context, id string) (*Endpoint, error) {
	var ep Endpoint
	if err := c.do(ctx, http.MethodPost, "/endpoints/"+url.PathEscape(id)+"/scan", nil, &ep); err != nil {
		return nil, err
	}
	return &ep, nil
}

// Billing methods

func (c *Client) GetSubscription(ctx context.Context) (*Subscription, error) {
	var s Subscription
	if err := c.do(ctx, http.MethodGet, "/billing/subscription", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Device login methods (krakenkey auth login --web). Both are
// unauthenticated; use a client without an API key.

func (c *Client) StartDeviceLogin(ctx context.Context, clientName string) (*DeviceCode, error) {
	body := map[string]string{}
	if clientName != "" {
		body["clientName"] = clientName
	}
	var dc DeviceCode
	if err := c.do(ctx, http.MethodPost, "/auth/device/code", body, &dc); err != nil {
		return nil, err
	}
	return &dc, nil
}

func (c *Client) PollDeviceLogin(ctx context.Context, deviceCode string) (*DeviceToken, error) {
	body := map[string]string{"deviceCode": deviceCode}
	var t DeviceToken
	if err := c.do(ctx, http.MethodPost, "/auth/device/token", body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}
