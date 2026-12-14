package mt19937

import "testing"

func TestMixKeyStandardVector(t *testing.T) {
	// Cancelling the feedback mask reduces the protocol schedule to the
	// reference init_by_array example from Nishimura and Matsumoto's
	// mt19937ar.c: seed 19650218 and key {0x123, 0x234, 0x345, 0x456}.
	var state State
	state.Seed(19650218)
	state.MixKey([4]uint32{0x123, 0x234, 0x345, 0x456}, [4]uint32{0x18c20f88})
	checkKeyStandardVector(t, state)
}

func TestMixPaddingKeyStandardVector(t *testing.T) {
	var state State
	state.Seed(19650218)
	state.MixPaddingKey([4]uint32{0x123, 0x234, 0x345, 0x456}, [4]uint32{0, 0xdd0bf527, 0xdd0bf527, 0xdd0bf527}, 0)
	checkKeyStandardVector(t, state)
}

func TestMixPaddingKeyReseed(t *testing.T) {
	for _, counter := range [...]uint32{1, 0x13ff, 0x1400, 0xffffffff} {
		var fresh, reseeded State
		fresh.Seed(19650218)
		reseeded = fresh
		key := [4]uint32{0x123, 0x234, 0x345, 0x456}
		feedback := [4]uint32{0x12345678, 0x9abcdef0, 0xfedcba98, 0x76543210}
		fresh.MixPaddingKey(key, feedback, 0)
		reseeded.MixPaddingKey(key, feedback, counter)
		if fresh[0] != 0x80000000 || reseeded[0] != 0x7fffffff {
			t.Fatalf("counter %#x: unexpected normalization", counter)
		}
		reseeded[0] = fresh[0]
		if reseeded != fresh {
			t.Fatalf("counter %#x: changed words beyond normalization", counter)
		}
	}
}

func checkKeyStandardVector(t *testing.T, state State) {
	t.Helper()
	if state[0] != 0x80000000 {
		t.Fatal("state was not normalized")
	}
	state.Twist()
	for i, want := range [...]uint32{
		1067595299, 955945823, 477289528, 4107218783, 4228976476,
		3344332714, 3355579695, 227628506, 810200273, 2591290167,
	} {
		if got := Temper(state[i]); got != want {
			t.Fatalf("output %d: got %d, want %d", i, got, want)
		}
	}
}
