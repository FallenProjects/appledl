package standalone

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

func alacTestHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func alacTestMaterial(t *testing.T) (m alacAESMaterial) {
	t.Helper()
	copy(m.key[:], alacTestHex(t, "2b7e151628aed2a6abf7158809cf4f3c"))
	copy(m.iv[:], alacTestHex(t, "000102030405060708090a0b0c0d0e0f"))
	return
}

func TestALACAESCBCSamples(t *testing.T) {
	// NIST SP 800-38A F.2.1, including CBC chaining across four blocks.
	encrypted := alacTestHex(t, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7")
	plain := alacTestHex(t, "6bc1bee22e409f96e93d7e117393172a"+
		"ae2d8a571e03ac9c9eb76fac45af8e51"+
		"30c81c46a35ce411e5fbc1191a0a52ef"+
		"f69f2445df4f9b17ad2b417be66c3710")
	d := newALACGoDecryptor(alacTestMaterial(t))
	defer d.Close()
	for _, tail := range []int{0, 1, 15} {
		input := append(bytes.Clone(encrypted), bytes.Repeat([]byte{0xb3}, tail)...)
		want := append(bytes.Clone(plain), input[len(encrypted):]...)
		original := bytes.Clone(input)
		for range 3 {
			got, err := d.DecryptALACSample(context.Background(), input)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("CBC sample, IV reset or tail differs", err)
			}
			if !bytes.Equal(input, original) {
				t.Fatal("input modified")
			}
			got[0] ^= 1
		}
	}
}

func TestALACCloneIsolation(t *testing.T) {
	d := newALACGoDecryptor(alacTestMaterial(t))
	var workers []*ALACGoDecryptor
	for range 8 {
		w, err := d.Clone(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		workers = append(workers, w)
	}
	d.Close()
	input := alacTestHex(t, "7649abac8119b246cee98e9b12e9197d")
	want := alacTestHex(t, "6bc1bee22e409f96e93d7e117393172a")
	var wg sync.WaitGroup
	for _, w := range workers {
		wg.Go(func() {
			defer w.Close()
			for range 20 {
				got, err := w.DecryptALACSample(context.Background(), input)
				if err != nil || !bytes.Equal(got, want) {
					t.Error("worker state leaked across samples or clones")
				}
			}
		})
	}
	wg.Wait()
	if _, err := d.Clone(context.Background()); err == nil {
		t.Fatal("cloned closed source")
	}
}

func TestALACGoDetachedLifecycle(t *testing.T) {
	d := newALACGoDecryptor(alacTestMaterial(t))
	defer d.Close()
	for size := 1; size < 16; size++ {
		sample := bytes.Repeat([]byte{byte(size)}, size)
		result, err := d.DecryptALACSample(context.Background(), sample)
		if err != nil || !bytes.Equal(result, sample) {
			t.Fatal("partial-block tail changed")
		}
		result[0] ^= 1
		if sample[0] != byte(size) {
			t.Fatal("input aliased output")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.DecryptALACSample(ctx, []byte{1}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
	if _, err := d.Clone(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("clone cancellation ignored")
	}
	for _, sample := range [][]byte{nil, make([]byte, alacSampleCapacity+1)} {
		if _, err := d.DecryptALACSample(context.Background(), sample); err == nil {
			t.Fatal("size bound ignored")
		}
	}
	if d.Stats().Samples != 15 {
		t.Fatal("failed calls counted as successes")
	}
	if fmt.Sprintf("%#v", d) != "ALACGoDecryptor{redacted}" || fmt.Sprintf("%#v", *d.material) != "alacAESMaterial{redacted}" {
		t.Fatal("private state formatting exposed")
	}
	material := d.material
	d.Close()
	d.Close()
	if *material != (alacAESMaterial{}) {
		t.Fatal("private material not cleared on close")
	}
	if _, err := d.DecryptALACSample(context.Background(), []byte{1}); err == nil {
		t.Fatal("closed decrypter accepted work")
	}
}

func TestReverseAES128Key(t *testing.T) {
	var last [16]byte
	copy(last[:], alacTestHex(t, "d014f9a8c9ee2589e13f0cc8b6630ca6"))
	if reverseAES128Key(last) != alacTestMaterial(t).key {
		t.Fatal("FIPS AES-128 key expansion inversion differs")
	}
}

func TestALACExchangeReusesCipherMaterial(t *testing.T) {
	material := alacTestMaterial(t)
	// An empty VM deliberately cannot execute instructions. A prepared exchange
	// must decrypt samples and create detached workers using only its AES data.
	p := &PlaybackExchange{gate: make(chan struct{}, 1), vm: &goVM{},
		contextReady: true, decryptContext: 1, alac: &material}
	t.Cleanup(func() {
		p.decryptContext = 0 // The synthetic fixture owns no native context.
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})
	block, err := aes.NewCipher(material.key[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1, 15, 16, 1023, 1024, 1025, alacSampleCapacity, bufferLimit} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte(i * 31)
		}
		encrypted := bytes.Clone(plain)
		whole := size / aes.BlockSize * aes.BlockSize
		cipher.NewCBCEncrypter(block, material.iv[:]).CryptBlocks(encrypted[:whole], encrypted[:whole])
		for range 2 {
			got, err := p.DecryptALACSample(t.Context(), encrypted)
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("exchange CBC mismatch at size %d: %v", size, err)
			}
		}
	}
	first := alacTestHex(t, "7649abac8119b246cee98e9b12e9197d")
	d, err := p.NewALACGoDecryptor(t.Context(), first)
	if err != nil {
		t.Fatal("cached worker creation", err)
	}
	defer d.Close()
	p.decryptContext = 0
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if material != (alacAESMaterial{}) || p.alac != nil {
		t.Fatal("exchange retained cipher material after close")
	}
	if _, err := p.DecryptALACSample(t.Context(), first); err == nil {
		t.Fatal("closed exchange accepted sample")
	}
	got, err := d.DecryptALACSample(t.Context(), first)
	if err != nil || !bytes.Equal(got, alacTestHex(t, "6bc1bee22e409f96e93d7e117393172a")) {
		t.Fatal("exchange close invalidated detached worker", err)
	}
}

func TestALACQueuedCancellation(t *testing.T) {
	d := newALACGoDecryptor(alacTestMaterial(t))
	defer d.Close()
	d.gate <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		_, err := d.DecryptALACSample(ctx, make([]byte, 16))
		result <- err
	}()
	cancel()
	err := <-result
	<-d.gate
	if !errors.Is(err, context.Canceled) || d.Stats().Samples != 0 {
		t.Fatal("queued cancellation failed", err)
	}
}
