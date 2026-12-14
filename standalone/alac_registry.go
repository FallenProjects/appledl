package standalone

import (
	"encoding/binary"
	"errors"
	"math"
	"time"
)

const alacOperation = "NfcRKVnxuKZy04KWbdFu71Ou"

func alacStatus(code int32) error {
	return &StatusError{Operation: alacOperation, Code: code}
}

// alacRegistry reads the data layout produced by the pinned license library.
// These addresses locate data only; lookup and decoding execute ordinary Go.
type alacRegistry struct {
	alacSetupReader
	write func(uint64, []byte)
}

func (r alacRegistry) word(address uint64) uint32 {
	return binary.LittleEndian.Uint32(r.data(address, 4))
}

func (r alacRegistry) put(address, value uint64) {
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], value)
	r.write(address, data[:])
}

func (r alacRegistry) descriptor(handle uint32) ([]byte, error) {
	registry := r.pointer(0x40762a68)
	slot := uint64(handle & 1023)
	if registry == 0 || r.word(0x40758884+slot*4)+uint32(0xa0cf292a) != handle {
		return nil, alacStatus(-42669)
	}
	seed := r.word(r.pointer(0x40760a10)+uint64(r.word(0x40762a70)&0x244d3244)) ^ 0x244d3246
	mask := r.pointer(r.pointer(0x4075fd88)) ^ 0xb02bb9f8dd5bcef6
	lookup := r.pointer(r.pointer(0x4075fd90)) ^ 0xdff7fae864ebc4f2
	for range 8 {
		seed ^= r.word(lookup + (uint64(seed) & mask))
	}
	pseed := seed * 0x244d3246
	encoded := r.pointer(registry+slot*8) + uint64(0xf5a531510aa665f1)
	var pointer [8]byte
	for i := range uint32(2) {
		m := pseed*(pseed+i) ^ pseed
		lane := ((uint32(encoded>>(32*i)) ^ m) - m) * 0x359c449b
		binary.LittleEndian.PutUint32(pointer[i*4:], lane)
	}
	for i := uint32(1); i < 8; i++ {
		j := ((pseed + i) ^ pseed) * 0x1000193 % i
		pointer[i], pointer[j] = pointer[j], pointer[i]
	}
	address := binary.LittleEndian.Uint64(pointer[:])
	dseed := uint32(address)*0x244d3246 ^ seed
	descriptor := r.data(address, 336)
	for i := uint32(1); i < 42; i++ {
		j := ((dseed + i) ^ dseed) * 0x1000193 % i
		for k := range uint32(8) {
			a, b := i*8+k, j*8+k
			descriptor[a], descriptor[b] = descriptor[b], descriptor[a]
		}
	}
	for i, value := range descriptor {
		descriptor[i] = value*0x9b ^ byte(dseed) ^ byte(uint32(i*i)-dseed*dseed)
	}
	return descriptor, nil
}

// alacClock uses the license protocol's time domain, not Unix time. Anchor is
// the wall-clock observation paired with baseline. A backward wall clock does
// not advance time. Differences use the unsigned 64-bit protocol arithmetic.
type alacClock struct {
	effective, baseline, anchor, pending uint64
}

func (c *alacClock) advance(now uint64) {
	if c.anchor == 0 {
		c.anchor = now
	} else if now > c.anchor && now-c.anchor > c.effective-c.baseline {
		c.effective = c.baseline + (now - c.anchor)
	}
}

func (c *alacClock) tick(now uint64) {
	c.effective = max(c.effective, c.pending)
	c.advance(now)
	c.pending = c.effective + 5
}

func (r alacRegistry) clockMask(mask uint32) uint64 {
	offset := int64(int32(r.word(0x40762a70) & mask))
	return r.pointer(r.pointer(0x40760a10)+uint64(offset)) & math.MaxInt64
}

func (r alacRegistry) clock() (state uint64, c alacClock, err error) {
	state = r.pointer(0x40758870) + uint64(0xa9ae6ae9f7d5a3bf)
	if state == 0 {
		return 0, c, alacStatus(-42651)
	}
	c.effective = r.pointer(r.pointer(state+8)) ^ 0x1c1c93b4c6e55580 ^ r.clockMask(0xa4246300)
	c.baseline = r.pointer(state+16) ^ 0x2ce1915ad0daab36 ^ r.clockMask(0xf6622758)
	c.anchor = r.pointer(state+56) ^ 0x6d2132a176eb20b9 ^ r.clockMask(0xd1858df8)
	c.pending = r.pointer(state+40) ^ 0x595300e8e4c03bc4 ^ r.clockMask(0x88b53710)
	return state, c, nil
}

func (r alacRegistry) saveClock(state uint64, c alacClock) {
	r.put(r.pointer(state+8), c.effective^0x1c1c93b4c6e55580^r.clockMask(0xa4246300))
	r.put(state+56, c.anchor^0x6d2132a176eb20b9^r.clockMask(0xd1858df8))
	r.put(state+40, c.pending^0x595300e8e4c03bc4^r.clockMask(0x88b53710))
}

func (r alacRegistry) checkDeadline(descriptor []byte, now uint64) error {
	deadline := binary.LittleEndian.Uint64(descriptor[288:]) + uint64(0xc6eead0f318f9113)
	if deadline > math.MaxUint32 {
		return nil
	}
	state, clock, err := r.clock()
	if err != nil {
		return err
	}
	clock.advance(now)
	r.saveClock(state, clock)
	if clock.effective > deadline {
		return alacStatus(-42656)
	}
	return nil
}

func (r alacRegistry) material(handle uint32, now uint64) (alacAESMaterial, error) {
	var empty alacAESMaterial
	descriptor, err := r.descriptor(handle)
	if err != nil {
		return empty, err
	}
	defer clear(descriptor)
	if err := r.checkDeadline(descriptor, now); err != nil {
		return empty, err
	}
	validation := binary.LittleEndian.Uint64(descriptor[328:]) + uint64(0xcbbd5b281e93b3ca)
	if validation < 0xe581c0c7 || validation > 0x32f0004a4c2785be {
		return empty, alacStatus(-42811)
	}
	if binary.LittleEndian.Uint32(descriptor[216:]) != 0xe1f158b5 {
		return empty, errors.New("ALAC context does not contain AES-CBC material")
	}
	reference := binary.LittleEndian.Uint32(descriptor[240:]) ^ 0x729179dd
	license, err := r.descriptor(reference)
	if err != nil {
		return empty, errors.New("ALAC license reference is unavailable")
	}
	defer clear(license)
	if err := r.checkDeadline(license, now); err != nil {
		return empty, err
	}
	if binary.LittleEndian.Uint32(license[216:]) != 0xe1f158b5 {
		return empty, errors.New("ALAC license does not contain AES-CBC material")
	}
	raw := r.data(binary.LittleEndian.Uint64(license[200:]), alacLicenseTableWords*4)
	defer clear(raw)
	return decodeALACLicense(license, raw)
}

// refreshALACClock services the license clock at its five-second sleep
// boundary. The exchange gate serializes access to the registry. Keeping the
// worker's next wake in sync prevents a later licensing call from applying the
// same tick again. No worker instructions or setup instructions execute here.
func (v *goVM) refreshALACClock(r alacRegistry, now time.Time) error {
	for _, worker := range v.threads[1:] {
		if worker.finished || now.Before(worker.wake) {
			continue
		}
		if v.libraries["libCoreLSKD.so"] != 0x40000000 || v.goContexts[worker.cpu].PC != 0x400d8f64 || worker.resumePC != 0 || worker.lockWait != 0 || worker.onceWait != 0 {
			return errors.New("ALAC license worker is not at its clock boundary")
		}
		state, clock, err := r.clock()
		if err != nil {
			return err
		}
		lock := v.rwlocks[r.pointer(state+24)]
		if lock != nil && (lock.writer != 0 || len(lock.readers) != 0) {
			return errors.New("ALAC license clock is locked")
		}
		clock.tick(uint64(now.Unix()))
		r.saveClock(state, clock)
		worker.wake = now.Add(5 * time.Second)
		v.imports["sleep"]++
	}
	return nil
}
