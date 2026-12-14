package scramble

import "encoding/binary"

// Bytes masks each byte by its position and seed, then permutes eight-byte
// words with a deterministic Sattolo shuffle. The length must be divisible by
// eight, with at most 2^32-1 words. All arithmetic wraps at its stated width.
// This is the recovered table representation transform, not a general cipher.
func Bytes(data []byte, seed uint32) {
	if len(data)%8 != 0 || uint64(len(data)/8) > uint64(^uint32(0)) {
		panic("scramble: invalid buffer length")
	}
	key := byte(seed)
	square := key * key
	for i, value := range data {
		position := byte(i)
		data[i] = (value ^ key ^ (position*position - square)) * 0x93
	}
	for i := len(data)/8 - 1; i > 0; i-- {
		j := int(((seed + uint32(i)) ^ seed) * 0x1000193 % uint32(i))
		a := binary.LittleEndian.Uint64(data[i*8:])
		b := binary.LittleEndian.Uint64(data[j*8:])
		binary.LittleEndian.PutUint64(data[i*8:], b)
		binary.LittleEndian.PutUint64(data[j*8:], a)
	}
}

// Lookup applies eight dependent XOR lookups. The mask addresses bytes, and
// each selected entry must contain a complete little-endian uint32.
func Lookup(seed, mask uint32, table []byte) uint32 {
	for range 8 {
		seed ^= binary.LittleEndian.Uint32(table[seed&mask:])
	}
	return seed
}

// PermuteWord applies the recovered Sattolo permutation to a word's bytes.
func PermuteWord(value uint64, seed uint32) uint64 {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], value)
	for i := 7; i > 0; i-- {
		j := int(((seed + uint32(i)) ^ seed) * 0x1000193 % uint32(i))
		b[i], b[j] = b[j], b[i]
	}
	result := binary.LittleEndian.Uint64(b[:])
	clear(b[:])
	return result
}

// MaskWord applies the two polynomial masks to an already permuted word.
func MaskWord(word uint64, seed uint32, scale [2]uint32) uint64 {
	var result uint64
	for lane, factor := range scale {
		mask := seed*(seed+uint32(lane)) ^ seed
		part := (mask + uint32(word>>uint(lane*32))*factor) ^ mask
		result |= uint64(part) << uint(lane*32)
	}
	return result
}
