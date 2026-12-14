package sap

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
)

// Signer holds an in-memory SAP session. Its owner serializes Sign and Close.
type Signer struct {
	cipher         *sessionCipher
	random         randomStream
	seed30, seed54 uint32
	f1Salt, ivSalt uint64
	blob           []byte
	f1Ready        bool
}

func (*Signer) String() string   { return "SAPSigner{redacted}" }
func (*Signer) GoString() string { return "SAPSigner{redacted}" }

func newSigner(source [576]byte, input1, input2 [16]byte, tail, record []byte, random randomStream, seed30, seed54 uint32, f1Salt, ivSalt uint64, platform uint32) (*Signer, error) {
	defer clear(source[:])
	c, err := newCipher(source)
	if err != nil {
		return nil, err
	}
	f2 := deriveF2(input1, input2)
	blob := []byte{3}
	blob = binary.BigEndian.AppendUint32(blob, platform)
	blob = binary.BigEndian.AppendUint32(blob, 256)
	blob = append(blob, make([]byte, 256)...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(16+len(tail)))
	blob = append(blob, f2[:]...)
	blob = append(blob, tail...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(record)))
	blob = append(blob, record...)
	blob = append(blob, make([]byte, (-len(blob))&15)...)
	return &Signer{cipher: c, random: random, seed30: seed30, seed54: seed54, f1Salt: f1Salt, ivSalt: ivSalt, blob: blob}, nil
}

func (s *Signer) Sign(ctx context.Context, body []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.cipher == nil {
		return nil, errors.New("SAP signer is closed")
	}
	if len(body) > 16<<20 {
		return nil, errors.New("SAP signing input exceeds bounds")
	}
	if !s.f1Ready {
		f1 := s.random.f1(s.seed30, s.f1Salt)
		copy(s.blob[9:265], f1[:])
		clear(f1[:])
		s.f1Ready = true
	}
	var iv [16]byte
	s.random.fill(s.seed54, s.ivSalt, &ivWhiten, 0x12, iv[:])
	hash := sha1.New()
	hash.Write(s.blob)
	hash.Write(body)
	var digest [sha1.Size]byte
	hash.Sum(digest[:0])
	var block [16]byte
	for i := range block {
		block[i] = iv[i] ^ digest[i]
	}
	block = s.cipher.encrypt(block)
	for i, value := range digest[16:] {
		block[i] ^= value
	}
	tag := s.cipher.encrypt(block)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	output := append([]byte{2}, iv[:]...)
	output = append(output, tag[:]...)
	output = binary.BigEndian.AppendUint32(output, uint32(len(s.blob)))
	return append(output, s.blob...), nil
}

func (s *Signer) Close() {
	if s.cipher != nil {
		s.cipher.clear()
	}
	clear(s.blob)
	*s = Signer{}
}
