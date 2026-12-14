package sap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// These independently generated vectors and the synthetic recipe come from
// ApplePackage's MIT-licensed SAP tests (see NOTICE). No input is server-issued.
func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func synthetic(t *testing.T) *Signer {
	t.Helper()
	x := uint32(0x53595031)
	word := func() uint32 { x ^= x << 13; x ^= x >> 17; x ^= x << 5; return x }
	fill := func(b []byte) {
		for i := range b {
			b[i] = byte(word())
		}
	}
	var source [576]byte
	fill(source[:])
	source[0xfa] = source[0xca] ^ 10
	source[0xf3] = source[0xc3] ^ 147
	if fmt.Sprintf("%x", sha256.Sum256(source[:])) != "bc89fa33012fa9d8639c174bc5fca3b9e037da8b91a1d42b0c82992963fd315a" {
		t.Fatal("synthetic recipe mismatch")
	}
	var input1, input2 [16]byte
	fill(input1[:])
	fill(input2[:])
	tail := make([]byte, 7)
	fill(tail)
	record := make([]byte, 159)
	n := copy(record, "SYNTHETIC TEST SESSION / NEVER SERVER-ISSUED / ")
	fill(record[n:])
	random := randomStream{cursor: 624}
	for i := range random.words {
		random.words[i] = word()
	}
	seed30, seed54 := word(), word()
	if f2 := deriveF2(input1, input2); !bytes.Equal(f2[:], fromHex(t, "ad1adda4bad5ada37fd54543681d001c")) {
		t.Fatalf("F2 mismatch: %x", f2)
	}
	s, err := newSigner(source, input1, input2, tail, record, random, seed30, seed54, 0x1234500044, 0x0feed00050, 7)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestSyntheticCipher(t *testing.T) {
	s := synthetic(t)
	blocks := [3][16]byte{}
	for i := range 16 {
		blocks[1][i] = byte(i)
		blocks[2][i] = 255
	}
	for i, expected := range []string{"8fcdc9e6d7c5009c7f489288231582de", "65810b6c7555809e4b87529110631a4c", "73d2bd4f671e9abe8b105aac1883036d"} {
		got := s.cipher.encrypt(blocks[i])
		if !bytes.Equal(got[:], fromHex(t, expected)) {
			t.Errorf("block %d: got %x want %s", i, got, expected)
		}
	}
}

func TestSyntheticSignatures(t *testing.T) {
	s := synthetic(t)
	bodies := [][]byte{nil, append([]byte("synthetic SAP\nbody-2"), 0, 255), make([]byte, 256)}
	for i := range bodies[2] {
		bodies[2][i] = byte(i)
	}
	want := []string{"ba76e674c73d9db75c2986233016b94b22e062556fd029d71733726519756517", "4acc6269de932c753260fecfa375a6405b5b63cf621a8adace3bd7b5f0305287", "853914149c9de004852fffa75a4489c3cdec3f179c92903e3d94b8b2d494e4e4"}
	var first []byte
	for i, body := range bodies {
		got, err := s.Sign(context.Background(), body)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 501 || fmt.Sprintf("%x", sha256.Sum256(got)) != want[i] {
			t.Errorf("signature %d: len=%d hash=%x", i, len(got), sha256.Sum256(got))
		}
		if i == 0 {
			first = got
			continue
		}
		if !bytes.Equal(first[37:], got[37:]) || bytes.Equal(first[1:17], got[1:17]) {
			t.Fatal("blob caching or IV advance mismatch")
		}
	}
	replay, err := synthetic(t).Sign(context.Background(), nil)
	if err != nil || !bytes.Equal(first, replay) {
		t.Fatal("replay mismatch", err)
	}
	changed, err := synthetic(t).Sign(context.Background(), []byte{1})
	if err != nil || !bytes.Equal(first[1:17], changed[1:17]) || !bytes.Equal(first[37:], changed[37:]) || bytes.Equal(first[17:33], changed[17:33]) {
		t.Fatal("body binding mismatch", err)
	}
	s.Close()
	if _, err := s.Sign(context.Background(), nil); err == nil {
		t.Fatal("closed signer accepted input")
	}
}

type handshakeVector struct {
	Entropy                                     [3]uint32
	Seconds                                     int64
	Microseconds                                uint32
	Request, Reply, RandomHash                  string
	Cursor, Seed30, Seed54                      uint32
	F2Input2, F2Tail, ResponseKey, ResponseEcho string
}

func fixtures(t *testing.T) ([]byte, []handshakeVector) {
	t.Helper()
	b, err := os.ReadFile("testdata/handshake.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Certificate string
		Cases       []handshakeVector
	}
	if err := json.Unmarshal(b, &fixture); err != nil {
		t.Fatal(err)
	}
	return fromHex(t, fixture.Certificate), fixture.Cases
}

func TestHandshakeVectors(t *testing.T) {
	cert, cases := fixtures(t)
	for i, v := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			h, err := begin(context.Background(), cert, v.Entropy, v.Seconds, v.Microseconds)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if !bytes.Equal(h.Request, fromHex(t, v.Request)) {
				t.Error("setup request mismatch")
			}
			if !bytes.Equal(h.responseKey[:], fromHex(t, v.ResponseKey)) || !bytes.Equal(h.responseEcho[:], fromHex(t, v.ResponseEcho)) {
				t.Error("response secrets mismatch")
			}
			if !bytes.Equal(h.material[:16], fromHex(t, v.F2Input2)) {
				t.Error("F2 input mismatch")
			}
			tail := bytes.Clone(h.material[16:])
			for i := range tail {
				tail[i] ^= 0x2d
			}
			if !bytes.Equal(tail, fromHex(t, v.F2Tail)) {
				t.Error("F2 tail mismatch")
			}
			s, err := h.Complete(context.Background(), fromHex(t, v.Reply), 1)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var words []byte
			for _, w := range s.random.words {
				words = binary.LittleEndian.AppendUint32(words, w)
			}
			if fmt.Sprintf("%x", sha256.Sum256(words)) != v.RandomHash || s.random.cursor != v.Cursor || s.seed30 != v.Seed30 || s.seed54 != v.Seed54 {
				t.Error("random state mismatch")
			}
			var source [576]byte
			for i := range source {
				source[i] = byte(i*17 + 3)
			}
			c, err := newCipher(source)
			if err != nil {
				t.Fatal(err)
			}
			defer c.clear()
			if s.cipher.encrypt([16]byte{}) != c.encrypt([16]byte{}) {
				t.Error("source mismatch")
			}
			var input1 [16]byte
			for i := range input1 {
				input1[i] = byte(i + 32 + 0x2d)
			}
			f2 := deriveF2(input1, [16]byte(fromHex(t, v.F2Input2)))
			if !bytes.Equal(s.blob[269:285], f2[:]) {
				t.Error("F2 mismatch")
			}
			if n := binary.BigEndian.Uint32(s.blob[285+len(tail):]); n != 159 {
				t.Errorf("record length %d", n)
			}
			if !h.closed {
				t.Error("handshake secrets retained")
			}
		})
	}
}

func TestHandshakeRejectsCorruption(t *testing.T) {
	cert, cases := fixtures(t)
	v := cases[0]
	reply := fromHex(t, v.Reply)
	bad := map[string][]byte{}
	for _, n := range []int{0, 20, 21, len(reply) - 1} {
		bad[fmt.Sprint("truncated-", n)] = bytes.Clone(reply[:n])
	}
	bad["unrelated"] = fromHex(t, cases[1].Reply)
	b := bytes.Clone(reply)
	binary.BigEndian.PutUint32(b[17:21], 0xffffffff)
	bad["length"] = b
	b = bytes.Clone(reply)
	b[21] ^= 1
	bad["ciphertext"] = b
	b = bytes.Clone(reply)
	n := int(binary.BigEndian.Uint32(b[17:21]))
	key, iv := [16]byte(fromHex(t, v.ResponseKey)), [16]byte(b[1:17])
	plain := cbc(b[21:21+n], key, iv, false)
	plain[1239] ^= 1
	copy(b[21:], cbc(plain, key, iv, true))
	bad["echo"] = b
	for name, b := range bad {
		t.Run(name, func(t *testing.T) {
			h, err := begin(context.Background(), cert, v.Entropy, v.Seconds, v.Microseconds)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if s, err := h.Complete(context.Background(), b, 1); err == nil {
				s.Close()
				t.Fatal("accepted invalid reply")
			}
			if !h.closed {
				t.Fatal("failed handshake retained secrets")
			}
		})
	}
	h, err := begin(context.Background(), cert, v.Entropy, v.Seconds, v.Microseconds)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	b = bytes.Clone(reply[:21+n+26])
	binary.BigEndian.PutUint32(b[21+n+21:], 1)
	s, err := h.Complete(context.Background(), b, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tailLen := len(fromHex(t, v.F2Tail))
	if got := binary.BigEndian.Uint32(s.blob[285+tailLen:]); got != 26 {
		t.Fatalf("record length %d", got)
	}
}

func TestUninitializedHandshake(t *testing.T) {
	var h Handshake
	if s, err := h.Complete(t.Context(), nil, 1); err == nil || s != nil {
		t.Fatal("uninitialized handshake accepted a reply")
	}
	if !h.closed {
		t.Fatal("failed handshake was not closed")
	}
}
