package mt19937

import (
	"bytes"
	"testing"
)

func TestPadding(t *testing.T) {
	for _, test := range []struct {
		name  string
		words []uint32
		want  []byte
	}{
		{"empty", nil, nil},
		{"reverse", []uint32{0x04030201}, []byte{0x67, 0x60, 0x61, 0x62}},
		{"tail", []uint32{0x04030201}, []byte{0x60, 0x61, 0x62}},
		{"skip zero bytes", []uint32{0x63016363, 0x63636363, 0x04030201}, []byte{0x61, 0x62, 0x62}},
		{"multiple words", []uint32{0x04030201, 0x08070605}, []byte{0x66, 0x67, 0x60, 0x61, 0x62}},
	} {
		t.Run(test.name, func(t *testing.T) {
			storage := bytes.Repeat([]byte{0xa5}, len(test.want)+2)
			calls := 0
			Padding(storage[1:len(storage)-1], func() uint32 {
				if calls >= len(test.words) {
					t.Fatal("consumed an extra word")
				}
				word := test.words[calls]
				calls++
				return word
			})
			if calls != len(test.words) || !bytes.Equal(storage[1:len(storage)-1], test.want) {
				t.Fatalf("padding=%x calls=%d", storage[1:len(storage)-1], calls)
			}
			if storage[0] != 0xa5 || storage[len(storage)-1] != 0xa5 {
				t.Fatal("wrote outside destination")
			}
		})
	}
}

func TestPaddingWordRollover(t *testing.T) {
	for _, initial := range []uint32{0, 1, 622, 623, 624, 625, ^uint32(0)} {
		var state State
		state.Seed(5489)
		reference := state
		index, expectedIndex := initial, initial
		for range 3 {
			reference.Twist()
			if expectedIndex >= 624 {
				expectedIndex = 0
			}
			want := Temper(reference[expectedIndex])
			expectedIndex++
			if got := state.NextPaddingWord(&index); got != want || index != expectedIndex || state != reference {
				t.Fatalf("initial index %d: padding stream or state differs", initial)
			}
		}
	}
}
