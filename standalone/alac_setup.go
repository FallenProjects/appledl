package standalone

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// alacAESMaterial is the complete state needed to decrypt mode-5 samples.
// The licensed setup encodes AES keys in affine byte tables. Decode those
// tables once; sample processing uses crypto/aes and crypto/cipher.
type alacAESMaterial struct {
	key [16]byte
	iv  [16]byte
}

func (alacAESMaterial) String() string   { return "alacAESMaterial{redacted}" }
func (alacAESMaterial) GoString() string { return "alacAESMaterial{redacted}" }

type alacSetupReader struct {
	read func(uint64, uint64) []byte
}

func (r alacSetupReader) data(address, size uint64) []byte {
	end := address + size
	if end < address || !(address >= 0x10000000 && end <= 0x50000000 || address >= arenaBase && end <= heapLimit) {
		panic("invalid ALAC setup address")
	}
	p := r.read(address, size)
	if uint64(len(p)) != size {
		panic("missing ALAC setup data")
	}
	return p
}

func (r alacSetupReader) byte(address uint64) byte {
	return r.data(address, 1)[0]
}

func (r alacSetupReader) pointer(address uint64) uint64 {
	return binary.LittleEndian.Uint64(r.data(address, 8))
}

// decodeALACSetup accepts only the setup layout pinned by the library hash.
// Offsets describe data fields in that layout, not instructions to execute.
// The table identities are checked before any key material is returned.
func decodeALACSetup(registers [32]uint64, read func(uint64, uint64) []byte) (material alacAESMaterial, err error) {
	defer func() {
		if recover() != nil {
			material = alacAESMaterial{}
			err = errors.New("invalid ALAC AES setup")
		}
	}()
	r := alacSetupReader{read: read}
	sp := registers[31]
	if sp < arenaBase+0xf0000-256*1024 || sp >= arenaBase+0xf0000 || sp%16 != 0 {
		return material, errors.New("invalid ALAC setup stack")
	}
	slot := func(offset uint64) uint64 { return r.pointer(sp + offset) }
	keyBase := slot(6880)
	keyByte := func(offset uint64) byte { return r.byte(keyBase+slot(offset)) - 37 }
	input := r.data(slot(6784), 256)
	output := r.data(slot(6240), 256)
	var enc, dec [256]byte
	defer clear(enc[:])
	defer clear(dec[:])
	inputZero, outputZero := input[0]-37, output[0]
	for i := range enc {
		enc[i] = (input[i] - 37) ^ inputZero
		dec[i] = output[i] ^ outputZero
	}
	for i := range enc {
		if dec[enc[i]] != byte(i) {
			return material, errors.New("invalid ALAC byte encoding")
		}
		for bit := 1; bit < 256; bit <<= 1 {
			if enc[i^bit] != enc[i]^enc[bit] {
				return material, errors.New("nonlinear ALAC byte encoding")
			}
		}
	}
	var inverse [256]byte
	for i := range inverse {
		inverse[aesSubByte(byte(i))] = byte(i)
	}
	var inputBias [4]byte
	var finalMask uint32
	for _, group := range []struct {
		offsets [4]uint64
		final   bool
	}{
		{[4]uint64{6688, 6704, 6744, 6656}, false},
		{[4]uint64{6752, 6672, 6720, 6736}, true},
	} {
		var seen [4]bool
		for _, offset := range group.offsets {
			raw := r.data(slot(offset), 1024)
			row, bias, mask, ok := normalizeALACTable(raw, enc, dec, inverse, group.final)
			if !ok || seen[row] {
				return material, errors.New("invalid ALAC AES table")
			}
			seen[row] = true
			if group.final {
				finalMask ^= mask
			} else {
				inputBias[row] = bias
			}
		}
	}
	// These fields contain the final encryption round key, in column order.
	keyOffsets := [...]uint64{6200, 6184, 6112, 6096, 5456, 6128, 5440, 6104, 6176, 6192, 6120, 6072, 5472, 5464, 6168, 6152}
	common := r.byte(slot(6224)) - 37
	var last [16]byte
	defer clear(last[:])
	for i, offset := range keyOffsets {
		last[i] = dec[inputZero^common^keyByte(offset)] ^ inputBias[i%4]
	}
	material.key = reverseAES128Key(last)

	// The final encoded round folds the first encryption key and CBC IV into
	// its output mask. Remove that key and the affine table masks to get the IV.
	ivOffsets := [...]uint64{5792, 5376, 5760, 5776, 5800, 5816, 5824, 5712, 5368, 5744, 5736, 5720, 5784, 5752, 5728, 5768}
	outputBias := [...]byte{86, 66, 168, 100, 37, 51, 83, 73, 20, 116, 159, 250, 216, 243, 171, 241}
	var chain [16]byte
	defer clear(chain[:])
	for i, offset := range [...]uint64{6768, 6800, 6816, 6832, 6848, 6864} {
		chain[i] = r.byte(sp + offset)
	}
	for i, register := range [...]int{27, 26, 0, 4, 24, 19, 17, 14, 15, 13} {
		chain[i+6] = byte(registers[register])
	}
	for i, offset := range ivOffsets {
		mask := byte(finalMask >> (24 - 8*(i%4)))
		material.iv[i] = mask ^ dec[keyByte(offset)^chain[i]^outputBias[i]] ^ outputZero ^ 208 ^ material.key[i]
	}
	return material, nil
}

// normalizeALACTable identifies an inverse AES T-table under affine byte
// encoding, input XOR and output XOR. A final-round table has no MixColumns.
func normalizeALACTable(raw []byte, enc, dec, inverse [256]byte, final bool) (row int, bias byte, mask uint32, ok bool) {
	var table [256]uint32
	defer clear(table[:])
	for i := range table {
		word := binary.LittleEndian.Uint32(raw[int(enc[i])*4:])
		for j := range 4 {
			table[i] |= uint32(dec[byte(word>>(8*j))]) << (8 * j)
		}
	}
	for candidateRow := range 4 {
		var standard [256]uint32
		for i, value := range inverse {
			if final {
				standard[i] = uint32(value) << (24 - 8*candidateRow)
			} else {
				word := uint32(aesMultiply(value, 14))<<24 | uint32(aesMultiply(value, 9))<<16 |
					uint32(aesMultiply(value, 13))<<8 | uint32(aesMultiply(value, 11))
				standard[i] = bits.RotateLeft32(word, -8*candidateRow)
			}
		}
		for candidateBias := range 256 {
			candidateMask := table[0] ^ standard[candidateBias]
			match := true
			for i := 1; i < 256; i++ {
				if table[i] != standard[i^candidateBias]^candidateMask {
					match = false
					break
				}
			}
			if match {
				if ok {
					return 0, 0, 0, false
				}
				row, bias, mask, ok = candidateRow, byte(candidateBias), candidateMask, true
			}
		}
	}
	return
}

func aesMultiply(x, y byte) (product byte) {
	for y != 0 {
		if y&1 != 0 {
			product ^= x
		}
		high := x & 128
		x <<= 1
		if high != 0 {
			x ^= 0x1b
		}
		y >>= 1
	}
	return
}

func aesSubByte(x byte) byte {
	power, inverse := x, byte(1)
	for exponent := 254; exponent != 0; exponent >>= 1 {
		if exponent&1 != 0 {
			inverse = aesMultiply(inverse, power)
		}
		power = aesMultiply(power, power)
	}
	return inverse ^ bits.RotateLeft8(inverse, 1) ^ bits.RotateLeft8(inverse, 2) ^
		bits.RotateLeft8(inverse, 3) ^ bits.RotateLeft8(inverse, 4) ^ 0x63
}

func reverseAES128Key(last [16]byte) (key [16]byte) {
	var words [44]uint32
	defer clear(words[:])
	for i := range 4 {
		words[40+i] = binary.BigEndian.Uint32(last[4*i:])
	}
	rcon := [...]byte{0, 1, 2, 4, 8, 16, 32, 64, 128, 27, 54}
	for i := 43; i >= 4; i-- {
		previous := words[i-1]
		if i%4 == 0 {
			previous = bits.RotateLeft32(previous, 8)
			var substituted uint32
			for j := range 4 {
				substituted |= uint32(aesSubByte(byte(previous>>(8*j)))) << (8 * j)
			}
			previous = substituted ^ uint32(rcon[i/4])<<24
		}
		words[i-4] = words[i] ^ previous
	}
	for i := range 4 {
		binary.BigEndian.PutUint32(key[i*4:], words[i])
	}
	return
}
