package standalone

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
)

func TestPlaybackDirectProtocol(t *testing.T) {
	p, err := NewPlaybackExchange(t.Context(), Config{}, "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	if len(p.vm.libraries) != 1 || p.vm.libraries["libCoreLSKD.so"] != 0x40000000 {
		t.Fatal("playback loaded unrelated images")
	}
	cert, err := os.ReadFile("../internal/playback/certificate.bin")
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if data, err := p.SPC(canceled, cert, "skd://offline-probe", 1); !errors.Is(err, context.Canceled) || len(data) != 0 || p.attempted {
		t.Fatal("canceled request consumed the exchange")
	}
	data, err := p.SPC(t.Context(), cert, "skd://offline-probe", 1)
	defer clear(data)
	if err != nil || len(data) != 5280 || p.exchange == 0 {
		t.Fatalf("SPC failed: %v", err)
	}
	if p.vm.imports["dlopen"] != 0 || p.vm.imports["dlsym"] != 0 {
		t.Fatal("playback called the storeapi loader")
	}
	if !bytes.Equal(p.vm.read(arenaBase+0xf0100, 104), make([]byte, 104)) {
		t.Fatal("playback retained request scratch data")
	}
	err = p.LoadCKC(t.Context(), make([]byte, 16))
	var status *StatusError
	if !errors.As(err, &status) || status.Operation != "C956s6fM" || status.Code != -42681 || p.contextReady {
		t.Fatalf("malformed CKC returned an unexpected status: %v", err)
	}
	if err := p.LoadCKC(t.Context(), make([]byte, 16)); err == nil {
		t.Fatal("CKC was processed twice")
	}
	for _, op := range []playbackOperation{playbackValidateContext, playbackDisposeContext} {
		code, err := p.call(t.Context(), op, 0)
		if err != nil || code != -42669 {
			t.Fatalf("invalid context returned status %d: %v", code, err)
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := p.SPC(t.Context(), cert, "skd://offline-probe", 1); err == nil || len(data) != 0 {
		clear(data)
		t.Fatal("closed playback accepted a request")
	}
}
