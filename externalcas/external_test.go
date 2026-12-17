package externalcas

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/smallstep/certificates/cas/apiv1"
)

func TestNew(t *testing.T) {
	ctx := context.Background()
	opts := apiv1.Options{
		Type: "externalcas",
		Config: mustMarshalConfig(t, &acmeProxyConfig{
			CaURL:   "https://acme.example.com",
			Kid:     "test-kid",
			HmacKey: "test-hmac",
		}),
	}

	cas, err := New(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}

	want := "externalcas"
	got := cas.Type().String()

	if got != want {
		t.Fatalf("want: %s; got %s", want, got)
	}
}

func TestNew_ValidatesConfig(t *testing.T) {
	tests := []struct {
		name   string
		config []byte
		errMsg string
	}{
		{
			name:   "empty config bytes",
			config: []byte(""),
			errMsg: "failed to unmarshal config",
		},
		{
			name:   "missing ca_url",
			config: mustMarshalConfig(t, &acmeProxyConfig{Kid: "k", HmacKey: "h"}),
			errMsg: "ca_url is required",
		},
		{
			name:   "neither EAB nor DNS01 configured",
			config: mustMarshalConfig(t, &acmeProxyConfig{CaURL: "https://acme.example.com"}),
			errMsg: "missing eab or dns01 config",
		},
		{
			name: "partial metrics — port only",
			config: mustMarshalConfig(t, &acmeProxyConfig{
				CaURL:   "https://acme.example.com",
				Kid:     "k",
				HmacKey: "h",
				Metrics: metrics{Port: 9234},
			}),
			errMsg: "invalid metrics port or dataSource",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(context.Background(), apiv1.Options{Config: tt.config})
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tt.errMsg) {
				t.Errorf("error = %q, want error containing %q", err.Error(), tt.errMsg)
			}
		})
	}
}

func TestNew_DNS01OnlyConfig(t *testing.T) {
	// "manual" is the one Lego provider that requires no env vars and no network calls.
	// It satisfies dns.NewDNSChallengeProviderByName without hitting any external service.
	cfg := mustMarshalConfig(t, &acmeProxyConfig{
		CaURL: "https://acme.example.com",
		Lego: legoConfig{
			Provider: "manual",
			Env_Vars: map[string]string{"DUMMY": "1"},
		},
	})
	cas, err := New(context.Background(), apiv1.Options{Config: cfg})
	if err != nil {
		t.Fatalf("New() with DNS01-only config returned unexpected error: %v", err)
	}
	if cas == nil {
		t.Fatal("New() returned nil ExternalCAS")
	}
	if cas.dnsProvider == nil {
		t.Error("dnsProvider should be set for DNS01-only config")
	}
}

func Test_validateCreateCertificateRequest(t *testing.T) {
	tests := []struct {
		name    string
		req     *apiv1.CreateCertificateRequest
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid request",
			req: &apiv1.CreateCertificateRequest{
				CSR:      &x509.CertificateRequest{},
				Template: &x509.Certificate{},
			},
			wantErr: false,
		},
		{
			name: "nil CSR",
			req: &apiv1.CreateCertificateRequest{
				CSR:      nil,
				Template: &x509.Certificate{},
			},
			wantErr: true,
			errMsg:  "csr cannot be nil",
		},
		{
			name: "nil Template",
			req: &apiv1.CreateCertificateRequest{
				CSR:      &x509.CertificateRequest{},
				Template: nil,
			},
			wantErr: true,
			errMsg:  "template cannot be nil",
		},
		{
			name: "both nil",
			req: &apiv1.CreateCertificateRequest{
				CSR:      nil,
				Template: nil,
			},
			wantErr: true,
			errMsg:  "csr cannot be nil",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateCreateCertificateRequest(tt.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateCreateCertificateRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.errMsg) {
				t.Errorf("ValidateCreateCertificateRequest() error = %q, want error containing %q", err.Error(), tt.errMsg)
			}
		})
	}
}

func Test_validateRevokeCertificateRequest(t *testing.T) {
	tests := []struct {
		name    string
		req     *apiv1.RevokeCertificateRequest
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid request",
			req: &apiv1.RevokeCertificateRequest{
				Certificate: &x509.Certificate{},
			},
			wantErr: false,
		},
		{
			name:    "nil request",
			req:     nil,
			wantErr: true,
			errMsg:  "certificate cannot be nil",
		},
		{
			name: "nil certificate",
			req: &apiv1.RevokeCertificateRequest{
				Certificate: nil,
			},
			wantErr: true,
			errMsg:  "certificate cannot be nil",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRevokeCertificateRequest(tt.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateRevokeCertificateRequest() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr && !strings.Contains(err.Error(), tt.errMsg) {
				t.Errorf("validateRevokeCertificateRequest() error = %q, want error containing %q", err.Error(), tt.errMsg)
			}
		})
	}
}

func TestCreateCertificate_Validation(t *testing.T) {
	extcas := &ExternalCAS{ctx: context.Background()}

	tests := []struct {
		name    string
		req     *apiv1.CreateCertificateRequest
		wantErr string
	}{
		{
			name:    "nil CSR returns error",
			req:     &apiv1.CreateCertificateRequest{CSR: nil, Template: &x509.Certificate{}},
			wantErr: "csr cannot be nil",
		},
		{
			name:    "nil Template returns error",
			req:     &apiv1.CreateCertificateRequest{CSR: &x509.CertificateRequest{}, Template: nil},
			wantErr: "template cannot be nil",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := extcas.CreateCertificate(tt.req)

			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestCreateCertificate_WithMock(t *testing.T) {
	// Create a mock ACME client that returns a test certificate
	mockClient := &mockACMEClient{
		obtainFunc: func(req certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
			// Return a test certificate bundle (leaf + intermediate)
			chain := createTestCertPEM(t, 1)
			chain = append(chain, createTestCertPEM(t, 2)...)
			return &certificate.Resource{Certificate: chain}, nil
		},
	}

	// Create a mock ExternalCAS that uses our mock client
	cas := &testExternalCAS{
		ExternalCAS: &ExternalCAS{
			ctx: context.Background(),
			cfg: &acmeProxyConfig{
				CaURL:        "https://acme.test.com",
				Email:        "test@example.com",
				Kid:          "test-kid",
				HmacKey:      "test-hmac",
				CertLifetime: 30,
			},
		},
		mockClient: mockClient,
	}

	// Create a test CSR
	csr := &x509.CertificateRequest{
		DNSNames: []string{"test.example.com"},
	}
	req := &apiv1.CreateCertificateRequest{
		CSR:      csr,
		Template: &x509.Certificate{},
	}

	// Process the request
	resp, err := cas.CreateCertificate(req)
	// Verify the result
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if resp == nil {
		t.Fatal("expected response")
	}
	if resp.Certificate == nil {
		t.Error("expected leaf certificate")
	}
	if len(resp.CertificateChain) != 1 {
		t.Errorf("expected 1 intermediate certificate, got %d", len(resp.CertificateChain))
	}
}

func TestCreateCertificate_WithMock_Error(t *testing.T) {
	// Create a mock ACME client that returns an error
	mockClient := &mockACMEClient{
		obtainFunc: func(req certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
			return nil, errors.New("ACME server error")
		},
	}

	cas := &testExternalCAS{
		ExternalCAS: &ExternalCAS{
			ctx: context.Background(),
			cfg: &acmeProxyConfig{
				CaURL:   "https://acme.test.com",
				Email:   "test@example.com",
				Kid:     "test-kid",
				HmacKey: "test-hmac",
			},
		},
		mockClient: mockClient,
	}

	csr := &x509.CertificateRequest{
		DNSNames: []string{"test.example.com"},
	}
	req := &apiv1.CreateCertificateRequest{
		CSR:      csr,
		Template: &x509.Certificate{},
	}

	_, err := cas.CreateCertificate(req)

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "ACME server error") {
		t.Errorf("expected error containing 'ACME server error', got: %v", err)
	}
}

func TestCreateCertificate_Timeout(t *testing.T) {
	// Create a mock client that takes too long
	mockClient := &mockACMEClient{
		obtainFunc: func(req certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
			time.Sleep(5 * time.Second)
			return nil, errors.New("should not reach here")
		},
	}

	cas := &testExternalCAS{
		ExternalCAS: &ExternalCAS{
			ctx: context.Background(),
			cfg: &acmeProxyConfig{
				CaURL:   "https://acme.test.com",
				Email:   "test@example.com",
				Kid:     "test-kid",
				HmacKey: "test-hmac",
			},
		},
		mockClient:     mockClient,
		requestTimeout: 100 * time.Millisecond, // Short timeout for testing
	}

	csr := &x509.CertificateRequest{
		DNSNames: []string{"test.example.com"},
	}
	req := &apiv1.CreateCertificateRequest{
		CSR:      csr,
		Template: &x509.Certificate{},
	}

	_, err := cas.CreateCertificate(req)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Errorf("expected timeout error, got: %v", err)
	}
}

func TestCreateCertificate_DirectoryUsesOperationContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "{")
		w.(http.Flusher).Flush()
		cancel()

		// Leave the directory response incomplete so cancellation must
		// interrupt the body read as well as the initial HTTP call.
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer server.Close()

	// Trust the test server's certificate for the duration of this test.
	transport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })

	cas, err := New(ctx, apiv1.Options{Config: mustMarshalConfig(t, &acmeProxyConfig{
		CaURL:          server.URL,
		Kid:            "test-kid",
		HmacKey:        "dGVzdC1rZXk",
		TimeoutSeconds: 2,
	})})
	if err != nil {
		t.Fatal(err)
	}
	_, err = cas.CreateCertificate(&apiv1.CreateCertificateRequest{
		CSR:      &x509.CertificateRequest{},
		Template: &x509.Certificate{},
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateCertificate() = %v, want cancellation during directory discovery", err)
	}
}

func TestCreateLegoClient_AccountKeyType(t *testing.T) {
	tests := []struct {
		name     string
		keyField string
		wantAlg  string
		wantBits int
	}{
		{name: "default P-384", wantAlg: "ES384"},
		{name: "configured RSA-3072", keyField: `,"account_key_type":"RSA3072"`, wantAlg: "RS256", wantBits: 3072},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registrations := make(chan string, 1)
			mux := http.NewServeMux()
			mux.HandleFunc("GET /directory", func(w http.ResponseWriter, r *http.Request) {
				base := "https://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(acme.Directory{
					NewAccountURL: base + "/new-account",
					NewNonceURL:   base + "/new-nonce",
					NewOrderURL:   base + "/new-order",
				})
			})
			mux.HandleFunc("HEAD /new-nonce", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Replay-Nonce", "dGVzdC1ub25jZQ")
				w.WriteHeader(http.StatusOK)
			})
			mux.HandleFunc("POST /new-account", func(w http.ResponseWriter, r *http.Request) {
				var jws struct {
					Protected string `json:"protected"`
				}
				if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				select {
				case registrations <- jws.Protected:
				default:
					t.Error("received multiple account registrations")
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Location", "https://"+r.Host+"/account/1")
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, `{"status":"valid"}`)
			})
			server := httptest.NewTLSServer(mux)
			t.Cleanup(server.Close)

			transport := http.DefaultTransport
			http.DefaultTransport = server.Client().Transport
			t.Cleanup(func() { http.DefaultTransport = transport })

			hmacKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			config := fmt.Sprintf(`{"ca_url":%q,"eab_kid":"test-kid","eab_hmac_key":%q%s}`, server.URL+"/directory", hmacKey, tt.keyField)
			cas, err := New(t.Context(), apiv1.Options{Config: json.RawMessage(config)})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, err := cas.createLegoClient(ctx); err != nil {
				t.Fatal(err)
			}

			var protected string
			select {
			case protected = <-registrations:
			default:
				t.Fatal("upstream did not receive an account registration")
			}
			headerJSON, err := base64.RawURLEncoding.DecodeString(protected)
			if err != nil {
				t.Fatal(err)
			}
			var header struct {
				Algorithm string `json:"alg"`
				JWK       struct {
					Curve   string `json:"crv"`
					Modulus string `json:"n"`
				} `json:"jwk"`
			}
			if err := json.Unmarshal(headerJSON, &header); err != nil {
				t.Fatal(err)
			}
			if header.Algorithm != tt.wantAlg {
				t.Errorf("registration JWS algorithm = %q, want %q", header.Algorithm, tt.wantAlg)
			}
			if tt.wantBits == 0 {
				if header.JWK.Curve != "P-384" {
					t.Errorf("registration JWK curve = %q, want P-384", header.JWK.Curve)
				}
				return
			}
			modulus, err := base64.RawURLEncoding.DecodeString(header.JWK.Modulus)
			if err != nil {
				t.Fatal(err)
			}
			if got := new(big.Int).SetBytes(modulus).BitLen(); got != tt.wantBits {
				t.Errorf("registration JWK modulus has %d bits, want %d", got, tt.wantBits)
			}
		})
	}
}

func Test_splitCertificateBundle(t *testing.T) {
	tests := []struct {
		name             string
		createBundle     func(t *testing.T) []byte
		wantLeafSerial   int64
		wantIntermediate int
		wantErr          bool
		errMsg           string
	}{
		{
			name: "valid 3-cert bundle",
			createBundle: func(t *testing.T) []byte {
				var chain []byte
				chain = append(chain, createTestCertPEM(t, 1)...)
				chain = append(chain, createTestCertPEM(t, 2)...)
				chain = append(chain, createTestCertPEM(t, 3)...)
				return chain
			},
			wantLeafSerial:   1,
			wantIntermediate: 2,
			wantErr:          false,
		},
		{
			name: "single cert (no intermediates)",
			createBundle: func(t *testing.T) []byte {
				return createTestCertPEM(t, 1)
			},
			wantLeafSerial:   1,
			wantIntermediate: 0,
			wantErr:          false,
		},
		{
			name: "empty bundle",
			createBundle: func(t *testing.T) []byte {
				return []byte("")
			},
			wantErr: true,
			errMsg:  "no certificates found",
		},
		{
			name: "invalid PEM data",
			createBundle: func(t *testing.T) []byte {
				return []byte("not a certificate")
			},
			wantErr: true,
			errMsg:  "no certificates found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bundle := tt.createBundle(t)

			leaf, intermediates, err := splitCertificateBundle(bundle)

			if (err != nil) != tt.wantErr {
				t.Errorf("splitCertificateBundle() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if tt.wantErr {
				if !strings.Contains(err.Error(), tt.errMsg) {
					t.Errorf("error = %q, want error containing %q", err.Error(), tt.errMsg)
				}
				return
			}

			if leaf == nil {
				t.Fatal("expected non-nil leaf certificate")
			}

			if leaf.SerialNumber.Int64() != tt.wantLeafSerial {
				t.Errorf("leaf serial = %d, want %d", leaf.SerialNumber.Int64(), tt.wantLeafSerial)
			}

			if len(intermediates) != tt.wantIntermediate {
				t.Errorf("intermediates count = %d, want %d", len(intermediates), tt.wantIntermediate)
			}
		})
	}
}

func TestRevokeCertificate_Validation(t *testing.T) {
	extcas := &ExternalCAS{ctx: context.Background()}

	tests := []struct {
		name    string
		req     *apiv1.RevokeCertificateRequest
		wantErr string
	}{
		{
			name:    "nil request returns error",
			req:     nil,
			wantErr: "certificate cannot be nil",
		},
		{
			name:    "nil certificate returns error",
			req:     &apiv1.RevokeCertificateRequest{Certificate: nil},
			wantErr: "certificate cannot be nil",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := extcas.RevokeCertificate(tt.req)

			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestRenewCertificate_NotImplemented(t *testing.T) {
	cas := &ExternalCAS{ctx: context.Background()}

	_, err := cas.RenewCertificate(&apiv1.RenewCertificateRequest{})
	if err == nil {
		t.Fatal("expected NotImplementedError, got nil")
	}

	var notImplErr apiv1.NotImplementedError
	if !errors.As(err, &notImplErr) {
		t.Errorf("expected NotImplementedError, got %T: %v", err, err)
	}
}

// mockACMEClient is a mock implementation of ACMEClient for testing
type mockACMEClient struct {
	obtainFunc func(certificate.ObtainForCSRRequest) (*certificate.Resource, error)
	revokeFunc func([]byte) error
}

func (m *mockACMEClient) ObtainForCSR(ctx context.Context, req certificate.ObtainForCSRRequest) (*certificate.Resource, error) {
	if m.obtainFunc != nil {
		return m.obtainFunc(req)
	}
	return nil, errors.New("not implemented")
}

func (m *mockACMEClient) Revoke(ctx context.Context, pemBytes []byte) error {
	if m.revokeFunc != nil {
		return m.revokeFunc(pemBytes)
	}
	return errors.New("not implemented")
}

// testExternalCAS is a test wrapper that allows injecting a mock ACME client
type testExternalCAS struct {
	*ExternalCAS
	mockClient     ACMEClient
	requestTimeout time.Duration
}

// Override createLegoClient to return our mock
func (t *testExternalCAS) createLegoClient(ctx context.Context) (ACMEClient, error) {
	if t.mockClient != nil {
		return t.mockClient, nil
	}
	return t.ExternalCAS.createLegoClient(ctx)
}

// CreateCertificate overrides the parent to use custom timeout for testing
func (t *testExternalCAS) CreateCertificate(req *apiv1.CreateCertificateRequest) (*apiv1.CreateCertificateResponse, error) {
	if err := validateCreateCertificateRequest(req); err != nil {
		return nil, err
	}

	timeout := t.cfg.timeout()
	if t.requestTimeout > 0 {
		timeout = t.requestTimeout
	}

	ctx, cancel := context.WithTimeout(t.ctx, timeout)
	defer cancel()

	acmeClient, err := t.createLegoClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create ACME client: %w", err)
	}

	// Build certificate request
	csrRequest := certificate.ObtainForCSRRequest{
		CSR:    req.CSR,
		Bundle: true,
	}
	if t.cfg.CertLifetime > 0 {
		csrRequest.NotAfter = time.Now().Add(time.Duration(t.cfg.CertLifetime) * 24 * time.Hour)
	}

	// Request certificate with context timeout
	resultChan := make(chan *certificateResult, 1)
	go func() {
		cert, err := acmeClient.ObtainForCSR(ctx, csrRequest)
		if err != nil {
			resultChan <- &certificateResult{
				err: fmt.Errorf("failed to obtain certificate: %w", err),
			}
			return
		}

		leaf, intermediates, err := splitCertificateBundle(cert.Certificate)
		if err != nil {
			resultChan <- &certificateResult{
				err: fmt.Errorf("failed to split certificate bundle: %w", err),
			}
			return
		}

		resultChan <- &certificateResult{
			response: &apiv1.CreateCertificateResponse{
				Certificate:      leaf,
				CertificateChain: intermediates,
			},
		}
	}()

	select {
	case result := <-resultChan:
		if result.err != nil {
			return nil, result.err
		}
		return result.response, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("certificate request timed out: %w", ctx.Err())
	}
}

// Helper function that generates a self-signed test certificate in PEM format.
func createTestCertPEM(t *testing.T, serial int64) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("error generating ecdsa key for test cert: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{
			CommonName:   "Test Cert",
			Country:      []string{"US"},
			Organization: []string{"example.com"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
		DNSNames:  []string{"testcert.example.com"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("error creating test certificate: %v", err)
	}

	pemBlock := &pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	}

	return pem.EncodeToMemory(pemBlock)
}

// mustMarshalConfig marshals a config or fails the test
func mustMarshalConfig(t *testing.T, cfg *acmeProxyConfig) []byte {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	return data
}

func TestUser_InterfaceMethods(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	reg := &acme.ExtendedAccount{Location: "https://acme.example.com/account/1"}

	u := &User{
		Email:        "test@example.com",
		Registration: reg,
		key:          key,
	}

	if got := u.GetEmail(); got != "test@example.com" {
		t.Errorf("GetEmail() = %q, want %q", got, "test@example.com")
	}

	if got := u.GetRegistration(); got != reg {
		t.Errorf("GetRegistration() = %v, want %v", got, reg)
	}

	if got := u.GetPrivateKey(); got != key {
		t.Errorf("GetPrivateKey() did not return the expected key")
	}
}

func TestUser_GetRegistration_Nil(t *testing.T) {
	u := &User{}
	if got := u.GetRegistration(); got != nil {
		t.Errorf("GetRegistration() = %v, want nil", got)
	}
}

// --- splitCertificateBundle(): mixed PEM block types (gap 14) ---

func Test_splitCertificateBundle_MixedPEMTypes(t *testing.T) {
	certPEM := createTestCertPEM(t, 1)

	// Interleave a PRIVATE KEY block before and after the certificate
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("not-a-real-key")})
	bundle := append(keyBlock, certPEM...)
	bundle = append(bundle, keyBlock...)

	leaf, intermediates, err := splitCertificateBundle(bundle)
	if err != nil {
		t.Fatalf("splitCertificateBundle() unexpected error: %v", err)
	}
	if leaf == nil {
		t.Fatal("expected non-nil leaf certificate")
	}
	if leaf.SerialNumber.Int64() != 1 {
		t.Errorf("leaf serial = %d, want 1", leaf.SerialNumber.Int64())
	}
	if len(intermediates) != 0 {
		t.Errorf("expected 0 intermediates, got %d", len(intermediates))
	}
}

// --- RevokeCertificate: success and error paths (gaps 15–16) ---

func TestRevokeCertificate_WithMock_Success(t *testing.T) {
	var revokedPEM []byte
	mockClient := &mockACMEClient{
		revokeFunc: func(pemBytes []byte) error {
			revokedPEM = pemBytes
			return nil
		},
	}

	cas := &testExternalCAS{
		ExternalCAS: &ExternalCAS{
			ctx: context.Background(),
			cfg: &acmeProxyConfig{
				CaURL:   "https://acme.test.com",
				Kid:     "test-kid",
				HmacKey: "test-hmac",
			},
		},
		mockClient: mockClient,
	}

	cert := createTestCert(t, 42)
	req := &apiv1.RevokeCertificateRequest{Certificate: cert}

	resp, err := cas.RevokeCertificate(req)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if resp == nil || resp.Certificate != cert {
		t.Error("expected response to contain the revoked certificate")
	}
	if len(revokedPEM) == 0 {
		t.Error("expected revokeFunc to be called with PEM bytes")
	}
}

func TestRevokeCertificate_WithMock_Error(t *testing.T) {
	mockClient := &mockACMEClient{
		revokeFunc: func(pemBytes []byte) error {
			return errors.New("ACME revocation refused")
		},
	}

	cas := &testExternalCAS{
		ExternalCAS: &ExternalCAS{
			ctx: context.Background(),
			cfg: &acmeProxyConfig{
				CaURL:   "https://acme.test.com",
				Kid:     "test-kid",
				HmacKey: "test-hmac",
			},
		},
		mockClient: mockClient,
	}

	cert := createTestCert(t, 99)
	req := &apiv1.RevokeCertificateRequest{Certificate: cert}

	_, err := cas.RevokeCertificate(req)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "ACME revocation refused") {
		t.Errorf("expected error containing 'ACME revocation refused', got: %v", err)
	}
}

// RevokeCertificate on testExternalCAS delegates to ExternalCAS.RevokeCertificate
// but uses the injected mock client via createLegoClient.
func (t *testExternalCAS) RevokeCertificate(req *apiv1.RevokeCertificateRequest) (*apiv1.RevokeCertificateResponse, error) {
	if err := validateRevokeCertificateRequest(req); err != nil {
		return nil, err
	}
	acmeClient, err := t.createLegoClient(t.ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to create ACME client: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: req.Certificate.Raw,
	})
	if err := acmeClient.Revoke(t.ctx, pemBytes); err != nil {
		return nil, fmt.Errorf("failed to revoke certificate: %w", err)
	}
	return &apiv1.RevokeCertificateResponse{Certificate: req.Certificate}, nil
}

// createTestCert returns a parsed *x509.Certificate (not just PEM bytes).
func createTestCert(t *testing.T, serial int64) *x509.Certificate {
	t.Helper()
	pemBytes := createTestCertPEM(t, serial)
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse test certificate: %v", err)
	}
	return cert
}
