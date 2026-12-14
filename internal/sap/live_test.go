package sap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

// This opt-in probe uses a fresh synthetic identity and an invented account.
// It logs only status/length metadata, never credentials or session material.
func TestLiveAcceptance(t *testing.T) {
	if os.Getenv("APPLEMUSIC_SAP_DIRECT_ONLINE") != "1" {
		t.Skip("live SAP probe requires opt-in")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	hc := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ua := "Configurator/2.17 (Macintosh; OS X 15.2; 24C5089c) AppleWebKit/0620.1.16.11.6"
	if os.Getenv("APPLEMUSIC_SAP_DIRECT_ANDROID") == "1" {
		ua = "Music/7.0.0 Android/15 model/GooglePixel9 build/1606 (dt:66) AMS/1"
	}
	request := func(method, endpoint string, body []byte, signature []byte) (int, []byte, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.GetBody = nil
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Content-Type", "application/x-apple-plist")
		if signature != nil {
			req.Header.Set("X-Apple-ActionSignature", base64.StdEncoding.EncodeToString(signature))
		}
		res, err := hc.Do(req)
		if err != nil {
			t.Fatalf("request failed: %T", err)
		}
		defer res.Body.Close()
		b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
		if err != nil {
			t.Fatal("response read failed")
		}
		return res.StatusCode, b, res.Header.Get("Location")
	}
	exchange := func(endpoint, key string, body []byte) []byte {
		t.Helper()
		method := "GET"
		if body != nil {
			method = "POST"
		}
		status, b, _ := request(method, endpoint, body, nil)
		defer clear(b)
		if status != 200 {
			t.Fatalf("setup HTTP %d", status)
		}
		var fields map[string]any
		if _, err := plist.Unmarshal(b, &fields); err != nil {
			t.Fatal("setup plist invalid")
		}
		out, ok := fields[key].([]byte)
		if !ok || len(out) == 0 {
			t.Fatal("setup field missing")
		}
		return out
	}
	cert := exchange("https://s.mzstatic.com/sap/setupCert.plist", "sign-sap-setup-cert", nil)
	defer clear(cert)
	h, err := Begin(ctx, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	body, err := plist.Marshal(map[string]any{"sign-sap-setup-buffer": h.Request}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	setup := "https://fpinit.itunes.apple.com/v1/signSapSetup"
	if os.Getenv("APPLEMUSIC_SAP_DIRECT_LEGACY") == "1" {
		setup += "/legacy"
	}
	reply := exchange(setup, "sign-sap-setup-buffer", body)
	defer clear(reply)
	s, err := h.Complete(ctx, reply, 66)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t.Logf("native setup accepted; legacy=%t", strings.HasSuffix(setup, "/legacy"))
	var entropy [32]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(entropy[:8])
	login, err := plist.Marshal(map[string]string{"appleId": hex.EncodeToString(entropy[8:20]) + "@example.invalid", "password": hex.EncodeToString(entropy[20:]), "attempt": "4", "guid": id, "rmp": "0", "why": "signIn"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(login)
	statuses := make([]int, 3)
	for i, variant := range []string{"signed", "unsigned", "corrupt"} {
		endpoint := "https://auth.itunes.apple.com/auth/v1/native/fast/?guid=" + id
		if os.Getenv("APPLEMUSIC_SAP_DIRECT_STORE") == "1" {
			endpoint = "https://buy.itunes.apple.com/WebObjects/MZFinance.woa/wa/authenticate/?guid=" + id
		}
		for redirects := 0; ; redirects++ {
			u, err := url.Parse(endpoint)
			if err != nil || u.Scheme != "https" || !strings.HasSuffix(u.Hostname(), ".apple.com") || u.User != nil || (u.Port() != "" && u.Port() != "443") {
				t.Fatal("unapproved auth endpoint")
			}
			signature, err := s.Sign(ctx, login)
			if err != nil {
				t.Fatal(err)
			}
			if variant == "unsigned" {
				clear(signature)
				signature = nil
			} else if variant == "corrupt" {
				signature[17] ^= 1
			}
			status, b, location := request("POST", endpoint, login, signature)
			clear(signature)
			if status >= 300 && status <= 308 && location != "" {
				clear(b)
				if redirects >= 3 {
					t.Fatal("redirect limit")
				}
				next, err := u.Parse(location)
				if err != nil {
					t.Fatal("invalid redirect")
				}
				endpoint = next.String()
				continue
			}
			var fields map[string]any
			_, err = plist.Unmarshal(b, &fields)
			t.Logf("variant=%s HTTP=%d bytes=%d plist=%t redirects=%d endpoint=%s%s", variant, status, len(b), err == nil, redirects, u.Host, u.Path)
			statuses[i] = status
			if i == 0 && (err != nil || fields["customerMessage"] != "MZFinance.BadLogin.Configurator_message") {
				t.Error("signed request did not reach expected synthetic-account response")
			}
			clear(b)
			break
		}
	}
	if fmt.Sprint(statuses) != "[200 403 403]" {
		t.Fatalf("acceptance controls failed: %v", statuses)
	}
}
