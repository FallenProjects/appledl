package standalone

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/FallenProjects/appledl"
	"github.com/FallenProjects/appledl/internal/sap"

	"howett.net/plist"
)

// SAPSigner owns a serialized, ephemeral Go signing session. Its identity must
// be the same StableID used by the local Device. Close clears the session.
type SAPSigner struct {
	identity          string
	gate              chan struct{}
	signer            *sap.Signer
	attempted, closed bool
}

func (*SAPSigner) String() string   { return "SAPSigner{redacted}" }
func (*SAPSigner) GoString() string { return "SAPSigner{redacted}" }

func NewSAPSigner(ctx context.Context, _ Config, androidID string) (*SAPSigner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(androidID)
	defer clear(id)
	if err != nil || len(id) != 8 {
		return nil, errors.New("SAP requires the local Android-ID text")
	}
	return &SAPSigner{identity: androidID, gate: make(chan struct{}, 1)}, nil
}

func (s *SAPSigner) run(ctx context.Context, fn func() error) error {
	if s == nil || s.gate == nil {
		return errors.New("SAP signer is not initialized")
	}
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.gate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.closed {
		return errors.New("SAP signer is closed")
	}
	return fn()
}

// Setup accepts the observed version-200 endpoints from Apple's current bag.
// It makes one certificate request and one setup POST, with no redirects or
// explicit retries. A failed setup requires closing and creating a new signer.
func (s *SAPSigner) Setup(ctx context.Context, client *http.Client, certURL, setupURL, userAgent string) error {
	if certURL != "https://s.mzstatic.com/sap/setupCert.plist" || setupURL != "https://fpinit.itunes.apple.com/v1/signSapSetup" {
		return errors.New("unsupported SAP setup endpoints")
	}
	hc := http.Client{Timeout: 30 * time.Second}
	if client != nil {
		hc = *client
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return s.run(ctx, func() error {
		if s.attempted {
			return errors.New("SAP setup already attempted")
		}
		s.attempted = true
		cert, err := sapRequest(ctx, &hc, "GET", certURL, "sign-sap-setup-cert", userAgent, nil)
		if err != nil {
			return err
		}
		defer clear(cert)
		handshake, err := sap.Begin(ctx, cert)
		if err != nil {
			return err
		}
		defer handshake.Close()
		body, err := plist.Marshal(map[string]any{"sign-sap-setup-buffer": handshake.Request}, plist.XMLFormat)
		if err != nil {
			return errors.New("encode SAP setup failed")
		}
		defer clear(body)
		response, err := sapRequest(ctx, &hc, "POST", setupURL, "sign-sap-setup-buffer", userAgent, body)
		if err != nil {
			return err
		}
		defer clear(response)
		// 66 is the Android platform recorded by the previous CoreFP signer.
		s.signer, err = handshake.Complete(ctx, response, 66)
		return err
	})
}

func sapRequest(ctx context.Context, client *http.Client, method, endpoint, key, userAgent string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("create SAP request failed")
	}
	req.GetBody = nil
	req.Header.Set("User-Agent", userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("SAP network request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &applemusic.HTTPError{StatusCode: response.StatusCode}
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, bufferLimit+1))
	defer clear(raw)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(raw) > bufferLimit {
		return nil, errors.New("invalid SAP response size")
	}
	var fields map[string]any
	if _, err = plist.Unmarshal(raw, &fields); err != nil {
		return nil, errors.New("invalid SAP response plist")
	}
	data, ok := fields[key].([]byte)
	if !ok || len(data) == 0 {
		return nil, errors.New("SAP response data missing")
	}
	return data, nil
}

// Sign signs exactly body, with no reserialization or compression.
func (s *SAPSigner) Sign(ctx context.Context, body []byte) (signature []byte, err error) {
	if len(body) == 0 || len(body) > bufferLimit {
		return nil, errors.New("invalid SAP signing input")
	}
	err = s.run(ctx, func() error {
		if s.signer == nil {
			return errors.New("SAP setup required")
		}
		var err error
		signature, err = s.signer.Sign(ctx, body)
		return err
	})
	return
}

func (s *SAPSigner) Close() error {
	if s == nil || s.gate == nil {
		return nil
	}
	s.gate <- struct{}{}
	defer func() { <-s.gate }()
	if !s.closed {
		s.closed = true
		if s.signer != nil {
			s.signer.Close()
			s.signer = nil
		}
	}
	return nil
}
