package sap

import "github.com/FallenProjects/appledl/internal/mt19937"

type randomStream struct {
	words  mt19937.State
	cursor uint32
}

func (r *randomStream) fill(seed uint32, salt uint64, table *[256]byte, mask byte, output []byte) {
	for remaining := len(output); remaining > 0; {
		word := r.words.NextPaddingWord(&r.cursor)
		for shift := uint(0); shift < 32 && remaining > 0; shift += 8 {
			hash := (seed ^ uint32(salt+uint64(remaining)-1)) & 0x7fffffff
			hash *= 0x84edb2eb
			hash ^= hash >> 16
			hash *= 0x84edb2eb
			value := byte(word>>shift) ^ byte(hash) ^ table[hash>>24] ^ mask
			if value != 0 {
				remaining--
				output[remaining] = value
			}
		}
	}
}

func (r *randomStream) initialize(entropy [3]uint32, seconds int64, microseconds uint32) [128]uint32 {
	defer clear(entropy[:])
	r.words.Seed(entropy[0])
	r.words.MixSAPKey([4]uint32{entropy[2], microseconds, uint32(seconds), entropy[1]})
	r.cursor = 0
	var pool [128]uint32
	for i := range pool {
		pool[i] = r.words.NextPaddingWord(&r.cursor)
	}
	for i := 0; i < 64; i += 4 {
		pool[i] |= ^pool[pool[i]&62] << 16
	}
	var discard [1024]byte
	r.fill(pool[12], 0x7ff9b0, &initializeWhiten, 0x35, discard[:])
	clear(discard[:])
	return pool
}

// f1 encodes two 128-byte halves with seven Feistel rounds. salt is an
// integer input to the protocol's whitening hash; it is never a pointer.
func (r *randomStream) f1(seed uint32, salt uint64) [256]byte {
	pre := f1Template
	defer clear(pre[:])
	r.fill(seed, salt, &f1Whiten, 0x27, pre[68:128])
	r.fill(seed, salt+0xaa, &f1Whiten, 0x27, pre[238:])
	var output [256]byte
	for half := range 2 {
		low := [64]byte(pre[half*128 : half*128+64])
		high := [64]byte(pre[half*128+64 : half*128+128])
		for range 7 {
			var state [80]byte
			copy(state[:64], high[:])
			copy(state[64:], f1RC[:])
			for i := range state {
				state[i] = (state[i] ^ 0x2d) + byte(i)
			}
			for i := range state {
				state[i] = f1Substitution[0][state[i]] + 0x25 + byte(i)
			}
			for _, constant := range [4]byte{0x5d, 0xae, 0xff, 0x50} {
				for i := range state {
					state[i] ^= constant + byte(i) + f1Substitution[1][state[(i+75)%80]] + f1Substitution[2][state[(i+55)%80]]
				}
			}
			for i := range state {
				state[i] = f1Substitution[3][state[i]] + 0xc4 + byte(i)
			}
			for i := range low {
				low[i] ^= state[i]
			}
			low, high = high, low
			clear(state[:])
		}
		for i := range low {
			output[half*128+i] = low[i] ^ 0x2d
			output[half*128+64+i] = high[i] ^ 0x2d
		}
		clear(low[:])
		clear(high[:])
	}
	return output
}
