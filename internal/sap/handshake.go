package sap

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"time"
)

const maxMessage = 1 << 20

// Handshake retains the ephemeral secrets for one protocol-200 setup exchange.
// Its owner must serialize access and call Close after completion or failure.
type Handshake struct {
	Request                   []byte
	random                    randomStream
	responseKey, responseEcho [16]byte
	material                  []byte
	seed30, seed54            uint32
	closed                    bool
}

func (*Handshake) String() string   { return "SAPHandshake{redacted}" }
func (*Handshake) GoString() string { return "SAPHandshake{redacted}" }

func Begin(ctx context.Context, certificate []byte) (*Handshake, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var entropy [12]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, errors.New("SAP entropy unavailable")
	}
	defer clear(entropy[:])
	now := time.Now()
	return begin(ctx, certificate, [3]uint32{binary.LittleEndian.Uint32(entropy[:4]), binary.LittleEndian.Uint32(entropy[4:8]), binary.LittleEndian.Uint32(entropy[8:])}, now.Unix(), uint32(now.Nanosecond()/1000))
}

func begin(ctx context.Context, certificate []byte, entropy [3]uint32, seconds int64, microseconds uint32) (h *Handshake, err error) {
	defer clear(entropy[:])
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if microseconds >= 1000000 {
		return nil, errors.New("invalid SAP clock")
	}
	key, serial, err := readCertificate(certificate)
	if err != nil {
		return nil, err
	}
	if _, err = loadTables(); err != nil {
		return nil, err
	}
	h = new(Handshake)
	defer func() {
		if err != nil {
			h.Close()
			h = nil
		}
	}()
	pool := h.random.initialize(entropy, seconds, microseconds)
	defer clear(pool[:])
	h.seed30, h.seed54 = pool[12], pool[21]
	var initial [33]byte
	h.random.fill(h.seed54, 0x7ffac0, &ivWhiten, 0x12, initial[:])
	h.material = bytes.Clone(initial[:16+int(initial[32]%17)])
	for i := range h.material {
		h.material[i] ^= 0x2d
	}
	clear(initial[:])
	var encryptionKey, iv [16]byte
	var authenticationKey, seed [20]byte
	defer clear(encryptionKey[:])
	defer clear(authenticationKey[:])
	defer clear(seed[:])
	for _, dst := range [][]byte{h.responseKey[:], h.responseEcho[:], encryptionKey[:], iv[:]} {
		h.random.fill(pool[15], 0x7ffc14, &exchangeWhiten, 0x4b, dst)
	}
	h.random.fill(pool[15], 0x7ffc24, &exchangeWhiten, 0x4b, authenticationKey[:])
	var plaintext [48]byte
	defer clear(plaintext[:])
	plaintext[0] = 2
	binary.BigEndian.PutUint32(plaintext[1:5], 1)
	copy(plaintext[5:21], h.responseKey[:])
	copy(plaintext[21:37], h.responseEcho[:])
	for i := range 11 {
		value := uint32(0x7ff812 - i)
		plaintext[37+i] = byte((value^0xba)*(value+0x11)) ^ 0x2d
	}
	var keys [36]byte
	defer clear(keys[:])
	copy(keys[:16], encryptionKey[:])
	copy(keys[16:], authenticationKey[:])
	h.random.fill(h.seed54, 0x7ff4e4, &ivWhiten, 0x12, seed[:])
	if err = ctx.Err(); err != nil {
		return h, err
	}
	keyBlock, err := rsa.EncryptOAEP(sha1.New(), bytes.NewReader(seed[:]), key, keys[:], nil)
	if err != nil {
		return h, errors.New("SAP setup key encryption failed")
	}
	encrypted := cbc(plaintext[:], encryptionKey, iv, true)
	defer clear(encrypted)
	mac := hmac.New(sha1.New, authenticationKey[:])
	mac.Write(encrypted)
	h.Request = append([]byte{1, byte(len(serial))}, serial...)
	h.Request = append(h.Request, keyBlock...)
	h.Request = append(h.Request, iv[:]...)
	h.Request = binary.BigEndian.AppendUint32(h.Request, uint32(len(encrypted)))
	h.Request = append(h.Request, encrypted...)
	h.Request = mac.Sum(h.Request)
	err = ctx.Err()
	return h, err
}

func readCertificate(container []byte) (*rsa.PublicKey, []byte, error) {
	if len(container) < 512 || len(container) > maxMessage {
		return nil, nil, errors.New("invalid SAP certificate container")
	}
	var selected *rsa.PublicKey
	var serial []byte
	selectedEnd := 0
	for at := 0; at < len(container)-4; at++ {
		if container[at] != 0x30 {
			continue
		}
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(container[at:], &raw); err != nil || len(raw.FullBytes) < 512 || at+len(raw.FullBytes) <= selectedEnd {
			continue
		}
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil || cert.SerialNumber.Sign() < 0 {
			continue
		}
		key, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok || key.N.BitLen() != 2048 || key.E < 3 || key.E&1 == 0 {
			continue
		}
		candidate := cert.SerialNumber.Bytes()
		if len(candidate) == 0 {
			candidate = []byte{0}
		}
		if candidate[0]&0x80 != 0 {
			candidate = append([]byte{0}, candidate...)
		}
		if len(candidate) > 127 {
			continue
		}
		selected, serial, selectedEnd = key, candidate, at+len(raw.FullBytes)
	}
	if selected == nil {
		return nil, nil, errors.New("SAP container has no RSA-2048 certificate")
	}
	return selected, serial, nil
}

func cbc(input []byte, key, iv [16]byte, encrypt bool) []byte {
	block, _ := aes.NewCipher(key[:])
	output := make([]byte, len(input))
	var mode cipher.BlockMode
	if encrypt {
		mode = cipher.NewCBCEncrypter(block, iv[:])
	} else {
		mode = cipher.NewCBCDecrypter(block, iv[:])
	}
	mode.CryptBlocks(output, input)
	return output
}

// Complete consumes a reply and binds its echoed secret to this exchange.
// platform identifies the client in the signature's authenticated metadata.
func (h *Handshake) Complete(ctx context.Context, reply []byte, platform uint32) (*Signer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if h.closed {
		return nil, errors.New("SAP handshake is closed")
	}
	defer h.Close()
	if len(h.material) < 16 || len(h.material) > 32 {
		return nil, errors.New("SAP handshake is not initialized")
	}
	if len(reply) < 21 || len(reply) > maxMessage || reply[0] != 2 {
		return nil, errors.New("invalid SAP setup response")
	}
	length := uint64(binary.BigEndian.Uint32(reply[17:21]))
	if length == 0 || length%16 != 0 || length+21+25 > uint64(len(reply)) {
		return nil, errors.New("invalid SAP setup ciphertext length")
	}
	offset := 21 + int(length)
	recordLength := uint64(binary.BigEndian.Uint32(reply[offset+21:offset+25])) + 25
	if recordLength > uint64(len(reply)-offset) {
		return nil, errors.New("invalid SAP signature record")
	}
	plaintext := cbc(reply[21:offset], h.responseKey, [16]byte(reply[1:17]), false)
	defer clear(plaintext)
	var fields [6][]byte
	at := 0
	for i, expected := range [6]int{16, 16, 16, 576, 576, 16} {
		if len(plaintext)-at < 4 || binary.BigEndian.Uint32(plaintext[at:at+4]) != uint32(expected) || len(plaintext)-at-4 < expected {
			return nil, errors.New("invalid decrypted SAP field")
		}
		at += 4
		fields[i] = plaintext[at : at+expected]
		at += expected
	}
	if subtle.ConstantTimeCompare(fields[5], h.responseEcho[:]) != 1 {
		return nil, errors.New("SAP reply belongs to another exchange")
	}
	var input1 [16]byte
	for i, value := range fields[2] {
		input1[i] = value + 0x2d
	}
	tail := bytes.Clone(h.material[16:])
	defer clear(tail)
	for i := range tail {
		tail[i] ^= 0x2d
	}
	f1Salt := uint64(0x604)
	if len(h.material) > 28 {
		f1Salt += 16
	}
	s, err := newSigner([576]byte(fields[4]), input1, [16]byte(h.material[:16]), tail, reply[offset:offset+int(recordLength)], h.random, h.seed30, h.seed54, f1Salt, 0x7fed90, platform)
	if err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (h *Handshake) Close() {
	clear(h.Request)
	clear(h.material)
	*h = Handshake{closed: true}
}
