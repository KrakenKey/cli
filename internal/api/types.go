// Package api provides the HTTP client and types for the KrakenKey REST API.
package api

import "time"

// Certificate status values.
const (
	CertStatusPending  = "pending"
	CertStatusIssuing  = "issuing"
	CertStatusIssued   = "issued"
	CertStatusFailed   = "failed"
	CertStatusRenewing = "renewing"
	CertStatusRevoking = "revoking"
	CertStatusRevoked  = "revoked"
)

// Domain represents a registered domain.
type Domain struct {
	ID               string    `json:"id"`
	Hostname         string    `json:"hostname"`
	VerificationCode string    `json:"verificationCode"`
	IsVerified       bool      `json:"isVerified"`
	CreatedAt        time.Time `json:"createdAt"`
}

// TlsCert represents a TLS certificate record.
type TlsCert struct {
	ID            int        `json:"id"`
	RawCsr        string     `json:"rawCsr"`
	ParsedCsr     *ParsedCsr `json:"parsedCsr"`
	CrtPem        string     `json:"crtPem"`
	ChainPem      string     `json:"chainPem"`
	Status        string     `json:"status"`
	ExpiresAt     *time.Time `json:"expiresAt"`
	LastRenewedAt *time.Time `json:"lastRenewedAt"`
	AutoRenew     bool       `json:"autoRenew"`
	RenewalCount  int        `json:"renewalCount"`
	FailureReason string     `json:"failureReason,omitempty"`
	// RenewalFailedAt is set when the last renewal failed while the current
	// certificate was still valid: the status stays issued, the PEM is the
	// old one and FailureReason says why. The API clears it when a renewal
	// is requested again. Older APIs never send it.
	RenewalFailedAt *time.Time `json:"renewalFailedAt,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	UserID          string     `json:"userId"`
	// RequestedNames holds the names of a certificate created without a
	// CSR (status awaiting_csr). Older APIs never send it.
	RequestedNames []string `json:"requestedNames,omitempty"`
}

// ParsedCsr is the server-parsed representation of the submitted CSR.
type ParsedCsr struct {
	Subject    []CsrSubjectField `json:"subject"`
	PublicKey  *CsrPublicKey     `json:"publicKey"`
	Extensions []CsrExtension    `json:"extensions"`
}

// CsrSubjectField is a single subject RDN (e.g. commonName, organization).
type CsrSubjectField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CsrPublicKey describes the public key embedded in the CSR.
type CsrPublicKey struct {
	KeyType   string `json:"keyType"`
	BitLength int    `json:"bitLength"`
}

// CsrExtension holds parsed certificate extensions (e.g. SANs).
type CsrExtension struct {
	AltNames []AltName `json:"altNames"`
}

// AltName is a Subject Alternative Name entry.
// Type 2 = dNSName, Type 7 = iPAddress.
type AltName struct {
	Type  int    `json:"type"`
	Value string `json:"value"`
}

// TlsCertDetails holds parsed details of an issued certificate.
// Only available for certs with status "issued".
type TlsCertDetails struct {
	SerialNumber string    `json:"serialNumber"`
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	ValidFrom    time.Time `json:"validFrom"`
	ValidTo      time.Time `json:"validTo"`
	KeyType      string    `json:"keyType"`
	KeySize      int       `json:"keySize"`
	Fingerprint  string    `json:"fingerprint"`
}

// TlsCertChainEntry holds parsed details for an intermediate certificate.
type TlsCertChainEntry struct {
	SerialNumber string `json:"serialNumber"`
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	ValidFrom    string `json:"validFrom"`
	ValidTo      string `json:"validTo"`
	Fingerprint  string `json:"fingerprint"`
}

// TlsCertChainInfo holds the full certificate chain.
type TlsCertChainInfo struct {
	LeafCert      TlsCertDetails      `json:"leafCert"`
	Intermediates []TlsCertChainEntry `json:"intermediates"`
	FullChainPem  string              `json:"fullChainPem"`
}

// CertResponse is returned by mutating cert operations (create, renew, revoke, retry).
type CertResponse struct {
	ID     int    `json:"id"`
	Status string `json:"status"`
	// Queued is set by retry when it renewed a certificate whose last
	// renewal failed: true when the renewal waits for a free slot.
	Queued *bool `json:"queued,omitempty"`
	// ServerTime is the response's Date header (zero when absent). It is
	// not part of the JSON body.
	ServerTime time.Time `json:"-"`
}

// Reasons the API gives for skipping a renewal requested with ifDue=true.
const (
	// RenewSkipNotDue: the certificate is outside the renewal window, or
	// its last renewal failed recently (RetryAfter is set).
	RenewSkipNotDue = "not_due"
	// RenewSkipInProgress: a renewal is already running or waiting for a
	// free slot (Queued).
	RenewSkipInProgress = "in_progress"
)

// RenewResponse is returned by POST /certs/tls/:id/renew. Skipped, Reason,
// ExpiresAt and RenewalWindowDays are only set by APIs that support the
// ifDue query parameter; Skipped is nil when the API did not send it.
type RenewResponse struct {
	ID                int        `json:"id"`
	Status            string     `json:"status"`
	Skipped           *bool      `json:"skipped,omitempty"`
	Reason            string     `json:"reason,omitempty"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	RenewalWindowDays int        `json:"renewalWindowDays,omitempty"`
	// RetryAfter is set on a not_due skip when the last renewal failed
	// recently: when ifDue renews again.
	RetryAfter *time.Time `json:"retryAfter,omitempty"`
	// Queued is true when the renewal (or, for an in_progress skip, the
	// renewal already requested) waits for a free slot.
	Queued *bool `json:"queued,omitempty"`
	// ServerTime is the response's Date header (zero when absent). It is
	// not part of the JSON body.
	ServerTime time.Time `json:"-"`
}

// WasSkipped reports whether the API skipped the renewal (ifDue=true and the
// certificate is outside the renewal window or already renewing).
func (r *RenewResponse) WasSkipped() bool { return r.Skipped != nil && *r.Skipped }

// IsQueued reports whether the API said the renewal waits for a free slot.
func (r *RenewResponse) IsQueued() bool { return r.Queued != nil && *r.Queued }

// UserProfile is the authenticated user's profile.
type UserProfile struct {
	ID             string         `json:"id"`
	Username       string         `json:"username"`
	Email          string         `json:"email"`
	DisplayName    string         `json:"displayName"`
	Plan           string         `json:"plan"`
	CreatedAt      time.Time      `json:"createdAt"`
	ResourceCounts ResourceCounts `json:"resourceCounts"`
}

// ResourceCounts holds current usage counts for a user.
type ResourceCounts struct {
	Domains      int `json:"domains"`
	Certificates int `json:"certificates"`
	APIKeys      int `json:"apiKeys"`
}

// APIKey represents a stored API key (secret not included after creation).
type APIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"createdAt"`
	ExpiresAt  *time.Time `json:"expiresAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
	LastUsedIP *string    `json:"lastUsedIp,omitempty"`
	// Scopes is nil for a full-access key. The limits below are nil when
	// the key isn't limited that way. Older APIs return none of them.
	Scopes           []string `json:"scopes"`
	AllowedDomainIDs []string `json:"allowedDomainIds"`
	AllowedCertIDs   []int    `json:"allowedCertIds"`
	AllowedIPs       []string `json:"allowedIps"`
}

// CreateAPIKeyResponse is returned when a new API key is created.
// The APIKey field contains the full secret — only shown once.
type CreateAPIKeyResponse struct {
	APIKey string `json:"apiKey"`
	ID     string `json:"id"`
	Name   string `json:"name"`
}

// Subscription represents the user's billing subscription.
type Subscription struct {
	Plan              string     `json:"plan"`
	Status            string     `json:"status"`
	CurrentPeriodEnd  *time.Time `json:"currentPeriodEnd"`
	CancelAtPeriodEnd bool       `json:"cancelAtPeriodEnd"`
	CreatedAt         time.Time  `json:"createdAt"`
}

// Endpoint represents a monitored endpoint.
type Endpoint struct {
	ID               string                    `json:"id"`
	UserID           string                    `json:"userId"`
	Host             string                    `json:"host"`
	Port             int                       `json:"port"`
	SNI              *string                   `json:"sni"`
	Label            *string                   `json:"label"`
	IsActive         bool                      `json:"isActive"`
	HostedRegions    []EndpointHostedRegion    `json:"hostedRegions"`
	ProbeAssignments []EndpointProbeAssignment `json:"probeAssignments"`
	CreatedAt        time.Time                 `json:"createdAt"`
	UpdatedAt        time.Time                 `json:"updatedAt"`
}

// EndpointHostedRegion links an endpoint to a hosted probe region.
type EndpointHostedRegion struct {
	ID         string    `json:"id"`
	EndpointID string    `json:"endpointId"`
	Region     string    `json:"region"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Probe represents a registered probe (connected or hosted).
type Probe struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	Mode       string     `json:"mode"`
	Region     *string    `json:"region"`
	OS         string     `json:"os"`
	Arch       string     `json:"arch"`
	Status     string     `json:"status"`
	LastSeenAt *time.Time `json:"lastSeenAt"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// EndpointProbeAssignment links an endpoint to a connected probe.
type EndpointProbeAssignment struct {
	ID         string    `json:"id"`
	EndpointID string    `json:"endpointId"`
	ProbeID    string    `json:"probeId"`
	Probe      *Probe    `json:"probe"`
	CreatedAt  time.Time `json:"createdAt"`
}

// APIError is the error shape returned by the KrakenKey API.
type APIError struct {
	StatusCode int    `json:"statusCode"`
	Message    string `json:"message"`
	ErrorText  string `json:"error"`
	Timestamp  string `json:"timestamp"`
	Path       string `json:"path"`
	Limit      *int   `json:"limit,omitempty"`
	Current    *int   `json:"current,omitempty"`
	Plan       string `json:"plan,omitempty"`
}

func (e *APIError) Error() string { return e.Message }

// Typed errors allow main.go to map errors to specific exit codes.

// DeviceCode is returned when a browser login starts.
type DeviceCode struct {
	DeviceCode              string `json:"deviceCode"`
	UserCode                string `json:"userCode"`
	VerificationURI         string `json:"verificationUri"`
	VerificationURIComplete string `json:"verificationUriComplete"`
	ExpiresIn               int    `json:"expiresIn"`
	Interval                int    `json:"interval"`
}

// Device login poll statuses.
const (
	DeviceStatusPending  = "pending"
	DeviceStatusSlowDown = "slow_down"
	DeviceStatusApproved = "approved"
	DeviceStatusDenied   = "denied"
	DeviceStatusExpired  = "expired"
)

// DeviceToken is the result of polling a browser login. APIKey, ID and
// Name are set only when Status is approved.
type DeviceToken struct {
	Status string `json:"status"`
	APIKey string `json:"apiKey,omitempty"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
}

// ErrAuth indicates an authentication failure (HTTP 401).
type ErrAuth struct{ Message string }

// ErrNotFound indicates the requested resource does not exist (HTTP 404).
type ErrNotFound struct{ Message string }

// ErrRateLimit indicates the request was rate-limited (HTTP 429).
type ErrRateLimit struct {
	Message    string
	RetryAfter string
}

// ErrConfig indicates a client-side configuration problem.
type ErrConfig struct{ Message string }

// ErrNetwork indicates a network-level failure (no response from server).
type ErrNetwork struct{ Message string }

func (e *ErrAuth) Error() string      { return e.Message }
func (e *ErrNotFound) Error() string  { return e.Message }
func (e *ErrRateLimit) Error() string { return e.Message }
func (e *ErrConfig) Error() string    { return e.Message }
func (e *ErrNetwork) Error() string   { return e.Message }
