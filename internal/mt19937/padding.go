package mt19937

// Padding writes the protocol's nonzero padding in reverse order. Each word is
// consumed least-significant byte first and each byte is XORed with 0x63.
// next supplies already-tempered words. An empty destination consumes none.
func Padding(dst []byte, next func() uint32) {
	_, _ = fillPadding(dst, func() (uint32, error) { return next(), nil })
}

func fillPadding(dst []byte, next func() (uint32, error)) (int, error) {
	remaining := len(dst)
	for remaining > 0 {
		word, err := next()
		if err != nil {
			return len(dst) - remaining, err
		}
		for shift := 0; shift < 32 && remaining > 0; shift += 8 {
			value := byte(word>>shift) ^ 0x63
			if value != 0 {
				remaining--
				dst[remaining] = value
			}
		}
	}
	return len(dst), nil
}

// NextPaddingWord advances the generator used by the padding protocol. Unlike
// the usual MT19937 stream, this protocol twists the entire state for each word.
// index is normalized at rollover and advanced after selecting the output word.
func (s *State) NextPaddingWord(index *uint32) uint32 {
	s.Twist()
	if *index >= uint32(len(s)) {
		*index = 0
	}
	word := Temper(s[*index])
	*index++
	return word
}
