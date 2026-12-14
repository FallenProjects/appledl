package standalone

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/FallenProjects/appledl"

	"howett.net/plist"
)

const sapCertURL = "https://s.mzstatic.com/sap/setupCert.plist"
const sapSetupURL = "https://fpinit.itunes.apple.com/v1/signSapSetup"

type sapTransport func(*http.Request) (*http.Response, error)

func (f sapTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newTestSAP(t *testing.T) *SAPSigner {
	t.Helper()
	s, err := NewSAPSigner(t.Context(), Config{}, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSAPLifecycle(t *testing.T) {
	for _, id := range []string{"", "0123456789abcde", "0123456789abcdef00", "zzzzzzzzzzzzzzzz"} {
		if s, err := NewSAPSigner(t.Context(), Config{}, id); err == nil || s != nil {
			t.Fatalf("accepted ID %q", id)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if s, err := NewSAPSigner(ctx, Config{}, "0123456789abcdef"); !errors.Is(err, context.Canceled) || s != nil {
		t.Fatal("constructor ignored cancellation")
	}
	for _, s := range []*SAPSigner{nil, {}} {
		if out, err := s.Sign(t.Context(), []byte("body")); err == nil || out != nil {
			t.Fatal("uninitialized signer accepted")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s := newTestSAP(t)
	for _, body := range [][]byte{nil, {}, make([]byte, bufferLimit+1), []byte("not ready")} {
		if out, err := s.Sign(t.Context(), body); err == nil || out != nil {
			t.Fatal("invalid sign accepted")
		}
	}
	// A waiter must honor cancellation even while another operation holds the gate.
	s.gate <- struct{}{}
	if _, err := s.Sign(ctx, []byte("body")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	<-s.gate
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(t.Context(), []byte("body")); err == nil {
		t.Fatal("signed after close")
	}
	if err := s.Setup(t.Context(), nil, sapCertURL, sapSetupURL, "test"); err == nil {
		t.Fatal("setup after close")
	}
}

type sapReadFailure struct {
	cancel context.CancelFunc
	closed bool
}

func (r *sapReadFailure) Read([]byte) (int, error) {
	if r.cancel != nil {
		r.cancel()
	}
	return 0, errors.New("sensitive read failure")
}
func (r *sapReadFailure) Close() error { r.closed = true; return nil }

func TestSAPSetupFailures(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		body           string
		transportError bool
	}{
		{"network", 0, "", true},
		{"redirect", http.StatusTemporaryRedirect, "", false},
		{"server", http.StatusServiceUnavailable, "", false},
		{"malformed", http.StatusOK, "not a plist", false},
		{"empty", http.StatusOK, "<plist><dict/></plist>", false},
		{"wrong type", http.StatusOK, "<plist><dict><key>sign-sap-setup-cert</key><string>wrong</string></dict></plist>", false},
		{"empty data", http.StatusOK, "<plist><dict><key>sign-sap-setup-cert</key><data/></dict></plist>", false},
		{"bad certificate", http.StatusOK, "<plist><dict><key>sign-sap-setup-cert</key><data>YWJj</data></dict></plist>", false},
		{"oversized", http.StatusOK, strings.Repeat("x", bufferLimit+1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestSAP(t)
			calls, redirects := 0, 0
			hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { redirects++; return nil }, Transport: sapTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != sapCertURL || r.Method != "GET" || r.GetBody != nil || r.Header.Get("User-Agent") != "sap-test" {
					t.Error("unexpected setup request")
				}
				if tc.transportError {
					return nil, errors.New("sensitive transport failure")
				}
				return &http.Response{StatusCode: tc.status, Header: http.Header{"Location": []string{"https://example.invalid/"}}, Body: io.NopCloser(strings.NewReader(tc.body)), Request: r}, nil
			})}
			err := s.Setup(t.Context(), hc, sapCertURL, sapSetupURL, "sap-test")
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("bad failure: %v", err)
			}
			if tc.status != 0 && tc.status != http.StatusOK {
				var he *applemusic.HTTPError
				if !errors.As(err, &he) || he.StatusCode != tc.status {
					t.Fatalf("HTTP status lost: %v", err)
				}
			}
			if err := s.Setup(t.Context(), hc, sapCertURL, sapSetupURL, "sap-test"); err == nil {
				t.Fatal("retried failed setup")
			}
			if _, err := s.Sign(t.Context(), []byte("body")); err == nil {
				t.Fatal("signed after failed setup")
			}
			if calls != 1 || redirects != 0 {
				t.Fatalf("requests=%d redirects=%d", calls, redirects)
			}
			// The caller's redirect policy must remain intact.
			hc.CheckRedirect(nil, nil)
			if redirects != 1 {
				t.Fatal("modified caller HTTP client")
			}
		})
	}
}

func TestSAPSetupCancellation(t *testing.T) {
	for _, duringRead := range []bool{false, true} {
		s := newTestSAP(t)
		ctx, cancel := context.WithCancel(t.Context())
		reader := &sapReadFailure{cancel: cancel}
		hc := &http.Client{Transport: sapTransport(func(r *http.Request) (*http.Response, error) {
			if !duringRead {
				cancel()
				return nil, ctx.Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: reader, Header: make(http.Header), Request: r}, nil
		})}
		if err := s.Setup(ctx, hc, sapCertURL, sapSetupURL, "test"); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation lost: %v", err)
		}
		if duringRead && !reader.closed {
			t.Fatal("response body not closed")
		}
		cancel()
	}
}

func TestSAPRequestEnvelope(t *testing.T) {
	body, err := plist.Marshal(map[string]any{"sign-sap-setup-buffer": []byte{1, 2, 3}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	reader := &sapReadFailure{}
	var responseBody io.ReadCloser = io.NopCloser(strings.NewReader(string(body)))
	hc := &http.Client{Transport: sapTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatal("invalid POST")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: responseBody, Header: make(http.Header), Request: r}, nil
	})}
	got, err := sapRequest(t.Context(), hc, "POST", sapSetupURL, "sign-sap-setup-buffer", "test", body)
	if err != nil || string(got) != string([]byte{1, 2, 3}) {
		t.Fatal("response data changed")
	}
	responseBody = reader
	if _, err := sapRequest(t.Context(), hc, "POST", sapSetupURL, "sign-sap-setup-buffer", "test", body); err == nil || strings.Contains(err.Error(), "sensitive") || !reader.closed {
		t.Fatal("read failure handling")
	}
}

func TestSAPRejectsUnapprovedEndpoints(t *testing.T) {
	s := newTestSAP(t)
	for _, endpoints := range [][2]string{{"https://example.invalid", sapSetupURL}, {sapCertURL, "https://example.invalid"}, {sapCertURL + "?x=1", sapSetupURL}} {
		if err := s.Setup(t.Context(), nil, endpoints[0], endpoints[1], "test"); err == nil {
			t.Fatal("unapproved endpoint accepted")
		}
	}
	if s.attempted {
		t.Fatal("invalid configuration consumed setup")
	}
}
