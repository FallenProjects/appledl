package standalone

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"time"
)

const alacSampleCapacity = 128 * 1024

// ALACGoDecryptor decrypts licensed ALAC samples with AES-128-CBC. Construction
// decodes the loaded license directly in Go. The worker retains only its key
// and IV, and may outlive its exchange.
type ALACGoDecryptor struct {
	gate     chan struct{}
	material *alacAESMaterial
	stats    ALACGoStats
}

func (*ALACGoDecryptor) String() string   { return "ALACGoDecryptor{redacted}" }
func (*ALACGoDecryptor) GoString() string { return "ALACGoDecryptor{redacted}" }

// ALACGoStats contains timings and counts only. SetupElapsed measures license
// decoding. SetupPages counts pages read during setup;
// workers retain no pages. Elapsed measures successful sample decryption calls.
type ALACGoStats struct {
	SetupElapsed time.Duration
	Elapsed      time.Duration
	Samples      int
	Bytes        uint64
	SetupPages   int
}

func newALACGoDecryptor(material alacAESMaterial) *ALACGoDecryptor {
	return &ALACGoDecryptor{gate: make(chan struct{}, 1), material: &material}
}

// NewALACGoDecryptor derives the AES key and IV for a loaded license.
// firstSample must be a complete encrypted access unit belonging to the context.
// Its size is checked for API compatibility; key decoding needs no sample data.
func (p *PlaybackExchange) NewALACGoDecryptor(ctx context.Context, firstSample []byte) (d *ALACGoDecryptor, err error) {
	if len(firstSample) < aes.BlockSize || len(firstSample) > alacSampleCapacity {
		return nil, errors.New("Go ALAC initialization sample size")
	}
	err = p.run(ctx, func() error {
		if err := p.prepareALAC(ctx, firstSample); err != nil {
			return err
		}
		d = newALACGoDecryptor(*p.alac)
		d.stats = p.alacSetup
		return nil
	})
	if err != nil && d != nil {
		d.Close()
		d = nil
	}
	return
}

// prepareALAC runs with the exchange gate held. Registry decoding is needed
// only once per license, regardless of how many detached workers are created.
func (p *PlaybackExchange) prepareALAC(ctx context.Context, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.contextReady || p.decryptContext == 0 {
		return errors.New("Go ALAC requires a loaded license")
	}
	if p.alac != nil {
		return nil
	}
	start := time.Now()
	v := p.vm
	pages := make(map[uint64]struct{})
	r := alacRegistry{
		read: func(address, size uint64) []byte {
			for a := address &^ uint64(4095); a < address+size; a += 4096 {
				pages[a] = struct{}{}
			}
			return v.read(address, size)
		},
		write: v.write,
	}
	if err := v.refreshALACClock(r, start); err != nil {
		return err
	}
	material, err := r.material(uint32(p.decryptContext), uint64(start.Unix()))
	defer func() { material = alacAESMaterial{} }()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.alac = new(alacAESMaterial)
	*p.alac = material
	p.alacSetup = ALACGoStats{SetupElapsed: time.Since(start), SetupPages: len(pages)}
	return nil
}

func decryptALAC(ctx context.Context, material alacAESMaterial, sample []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(material.key[:])
	if err != nil {
		return nil, err
	}
	result := bytes.Clone(sample)
	mode := cipher.NewCBCDecrypter(block, material.iv[:])
	complete := len(result) / aes.BlockSize * aes.BlockSize
	for offset := 0; offset < complete; {
		if err := ctx.Err(); err != nil {
			clear(result)
			return nil, err
		}
		end := min(offset+1024, complete)
		mode.CryptBlocks(result[offset:end], result[offset:end])
		offset = end
	}
	if err := ctx.Err(); err != nil {
		clear(result)
		return nil, err
	}
	return result, nil
}

// DecryptALACSample decrypts one access unit, resetting the CBC IV for each
// sample and preserving its final partial block. Input is never modified.
func (d *ALACGoDecryptor) DecryptALACSample(ctx context.Context, sample []byte) ([]byte, error) {
	if len(sample) == 0 || len(sample) > alacSampleCapacity {
		return nil, errors.New("Go ALAC sample size")
	}
	select {
	case d.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-d.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.material == nil {
		return nil, errors.New("Go ALAC decrypter is closed")
	}
	start := time.Now()
	result, err := decryptALAC(ctx, *d.material, sample)
	if err != nil {
		return nil, err
	}
	d.stats.Elapsed += time.Since(start)
	d.stats.Samples++
	d.stats.Bytes += uint64(len(sample))
	return result, nil
}

func (d *ALACGoDecryptor) Stats() ALACGoStats {
	d.gate <- struct{}{}
	defer func() { <-d.gate }()
	return d.stats
}

// Clone creates an independent worker. It may outlive the source and must be
// closed by the caller. No license request or setup runtime is needed.
func (d *ALACGoDecryptor) Clone(ctx context.Context) (*ALACGoDecryptor, error) {
	select {
	case d.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-d.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.material == nil {
		return nil, errors.New("Go ALAC decrypter is closed")
	}
	return newALACGoDecryptor(*d.material), nil
}

func (d *ALACGoDecryptor) Close() {
	d.gate <- struct{}{}
	defer func() { <-d.gate }()
	if d.material != nil {
		*d.material = alacAESMaterial{}
		d.material = nil
	}
}
