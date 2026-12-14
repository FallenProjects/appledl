package mt19937

// MixKey applies the protocol's keyed initialization to an already seeded
// state. It differs from MT19937 init_by_array: the four key words alternate
// with XOR feedback between uses. The inputs are left unchanged.
func (s *State) MixKey(key, feedback [4]uint32) {
	defer clear(key[:])
	defer clear(feedback[:])
	// The first word has an additional fixed mask in the protocol schedule.
	feedback[0] ^= 0x18c20f88
	s.mixKey(key, feedback)
}

// MixSAPKey applies the fixed changing-key schedule used by SAP setup.
func (s *State) MixSAPKey(key [4]uint32) {
	defer clear(key[:])
	s.mixKey(key, [4]uint32{0x200, 0x201, 0x201, 0x201})
}

// MixPaddingKey applies the padding generator's keyed initialization. The
// caller supplies its first feedback word; the other three use the padding
// protocol's fixed mask. A fresh counter uses MT19937's usual high-bit
// normalization; reseeding an existing stream uses its complement instead.
// The inputs are left unchanged.
func (s *State) MixPaddingKey(key, feedback [4]uint32, previousCounter uint32) {
	defer clear(key[:])
	defer clear(feedback[:])
	for i := 1; i < len(feedback); i++ {
		feedback[i] ^= 0xdd0bf527
	}
	s.mixKey(key, feedback)
	if previousCounter != 0 {
		s[0] = 0x7fffffff
	}
}

func (s *State) mixKey(key, feedback [4]uint32) {
	defer clear(key[:])
	defer clear(feedback[:])
	index, keyIndex := 1, 0
	for range len(s) {
		previous := s[index-1]
		s[index] = (s[index] ^ ((previous ^ previous>>30) * 1664525)) + key[keyIndex] + uint32(keyIndex)
		index++
		if index == len(s) {
			s[0] = s[len(s)-1]
			index = 1
		}
		keyIndex = (keyIndex + 1) % len(key)
		key[keyIndex] ^= feedback[keyIndex]
	}
	for range len(s) - 1 {
		previous := s[index-1]
		s[index] = (s[index] ^ ((previous ^ previous>>30) * 1566083941)) - uint32(index)
		index++
		if index == len(s) {
			s[0] = s[len(s)-1]
			index = 1
		}
	}
	s[0] = 0x80000000
}
