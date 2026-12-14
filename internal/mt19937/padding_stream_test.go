package mt19937

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func standardPaddingSeed() (PaddingSeed, error) {
	// Cancel the feedback mask to use the published init_by_array vector.
	return PaddingSeed{
		Seed:     19650218,
		Key:      [4]uint32{0x123, 0x234, 0x345, 0x456},
		Feedback: [4]uint32{0, 0xdd0bf527, 0xdd0bf527, 0xdd0bf527},
	}, nil
}

func TestPaddingGeneratorReseed(t *testing.T) {
	for _, test := range []struct {
		counter uint32
		want    []uint32
	}{
		{0, []uint32{1}},
		{0x13fe, []uint32{0x13ff, 0x1400, 0, 1}},
		{0x13ff, []uint32{0x1400, 0, 1}},
		{0x1400, []uint32{0, 1}},
		{0xffffffff, []uint32{0, 1}},
	} {
		t.Run(fmt.Sprintf("%x", test.counter), func(t *testing.T) {
			g := PaddingGenerator{Counter: test.counter}
			calls := 0
			for _, counter := range test.want {
				word, err := g.Next(func() (PaddingSeed, error) {
					calls++
					return standardPaddingSeed()
				})
				if err != nil || g.Counter != counter {
					t.Fatalf("counter = %#x, want %#x; error = %v", g.Counter, counter, err)
				}
				if counter == 1 {
					if calls != 1 || word != 1067595299 || g.Index != 1 {
						t.Fatalf("reseed: calls=%d word=%d index=%d", calls, word, g.Index)
					}
				} else if calls != 0 || word != 0 {
					t.Fatal("reseeded before consuming the expired state")
				}
			}
		})
	}
}

func TestPaddingGeneratorInitializationFailure(t *testing.T) {
	errEntropy := errors.New("entropy unavailable")
	for _, test := range []struct {
		name       string
		initialize func() (PaddingSeed, error)
		want       error
	}{
		{"missing", nil, ErrPaddingSeedRequired},
		{"failed", func() (PaddingSeed, error) { return PaddingSeed{}, errEntropy }, errEntropy},
	} {
		t.Run(test.name, func(t *testing.T) {
			g := PaddingGenerator{Index: 623}
			g.State.Seed(5489)
			before := g
			if _, err := g.Next(test.initialize); !errors.Is(err, test.want) || g != before {
				t.Fatalf("error=%v, state changed=%t", err, g != before)
			}
			if word, err := g.Next(standardPaddingSeed); err != nil || word != 1067595299 {
				t.Fatalf("retry: word=%d error=%v", word, err)
			}
		})
	}
}

func TestPaddingGeneratorEmptyFill(t *testing.T) {
	for _, counter := range []uint32{0, 1, 0x1400, 0xffffffff} {
		g := PaddingGenerator{Counter: counter}
		before := g
		n, err := g.Fill(nil, func() (PaddingSeed, error) {
			t.Fatal("empty fill requested seed material")
			return PaddingSeed{}, nil
		})
		if n != 0 || err != nil || g != before {
			t.Fatalf("empty fill: n=%d error=%v state changed=%t", n, err, g != before)
		}
	}
}

func TestPaddingGeneratorFillRetry(t *testing.T) {
	g := PaddingGenerator{Counter: 0x1400}
	storage := bytes.Repeat([]byte{0xa5}, 9)
	dst := storage[1:8]
	n, err := g.Fill(dst, nil)
	if n != 4 || !errors.Is(err, ErrPaddingSeedRequired) || g.Counter != 0 || g.Index != 1 {
		t.Fatalf("partial fill: n=%d error=%v counter=%d index=%d", n, err, g.Counter, g.Index)
	}
	if !bytes.Equal(storage, []byte{0xa5, 0xa5, 0xa5, 0xa5, 0x63, 0x63, 0x63, 0x63, 0xa5}) {
		t.Fatalf("partial destination = %x", storage)
	}
	n, err = g.Fill(dst[:len(dst)-n], standardPaddingSeed)
	// The first reference word is 0x3fa23623; reverse its low three bytes
	// and XOR each with 0x63. The unused high byte is discarded.
	if n != 3 || err != nil || !bytes.Equal(storage, []byte{0xa5, 0xc1, 0x55, 0x40, 0x63, 0x63, 0x63, 0x63, 0xa5}) {
		t.Fatalf("retry: n=%d error=%v destination=%x", n, err, storage)
	}
	if g.Counter != 1 || g.Index != 1 {
		t.Fatal("retry consumed extra words")
	}
}
