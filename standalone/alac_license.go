package standalone

import (
	"encoding/binary"
	"errors"
)

const alacLicenseTableWords = 2671

// decodeALACLicense reads the AES representation in a decoded license
// descriptor. The table contains an encoded key schedule, inverse AES tables,
// and mutually inverse linear byte maps. No instruction execution is involved.
func decodeALACLicense(descriptor, raw []byte) (alacAESMaterial, error) {
	var material alacAESMaterial
	if len(descriptor) != 336 || len(raw) != alacLicenseTableWords*4 {
		return material, errors.New("invalid ALAC license data size")
	}
	var words [alacLicenseTableWords]uint32
	defer clear(words[:])
	for i := range words {
		physical := i * 1150 % alacLicenseTableWords
		words[i] = binary.LittleEndian.Uint32(raw[physical*4:]) * alacTableFactors[i]
	}
	var enc, dec [256]byte
	defer clear(enc[:])
	defer clear(dec[:])
	for i := range enc {
		enc[i] = byte(words[2100+i] ^ words[2100])
		dec[i] = byte(words[2356+i] ^ words[2356])
	}
	for i := range enc {
		if dec[enc[i]] != byte(i) {
			return material, errors.New("invalid ALAC license byte maps")
		}
		for bit := 1; bit < 256; bit <<= 1 {
			if enc[i^bit] != enc[i]^enc[bit] {
				return material, errors.New("nonlinear ALAC license byte map")
			}
		}
	}
	var inverse [256]byte
	for i := range inverse {
		inverse[aesSubByte(byte(i))] = byte(i)
	}
	var table [1024]byte
	defer clear(table[:])
	for group := range 8 {
		for i := range 256 {
			binary.LittleEndian.PutUint32(table[i*4:], words[52+group*256+i])
		}
		row, bias, mask, ok := normalizeALACTable(table[:], enc, dec, inverse, group >= 4)
		if !ok || row != group%4 || bias != 0x64 || mask != 0x64646464 {
			return material, errors.New("invalid ALAC license AES table")
		}
	}
	permutation := alacKeyPermutation(words[2612] ^ words[2613])
	defer clear(permutation[:])
	var first, last [16]byte
	defer clear(first[:])
	defer clear(last[:])
	for i := range first {
		shift := 24 - 8*(i%4)
		first[i] = dec[permutation[byte(words[40+i/4]>>shift)]] ^ 0x64
		last[i] = dec[permutation[byte(words[i/4]>>shift)]] ^ 0x64
	}
	if reverseAES128Key(last) != first {
		return material, errors.New("inconsistent ALAC license AES key schedule")
	}
	material.key = first
	for i := range material.iv {
		material.iv[i] = descriptor[220+i] - 50
	}
	return material, nil
}

// alacKeyPermutation composes four affine maps according to the license's
// two permutation exponents. Each map is its bias plus eight basis images.
func alacKeyPermutation(seed uint32) (permutation [256]byte) {
	apply := func(value, bias byte, basis [8]byte) byte {
		for bit, image := range basis {
			if value&(1<<bit) != 0 {
				bias ^= image
			}
		}
		return bias
	}
	x, y := seed%1027, seed%1025
	for i := range permutation {
		value := byte(i) ^ 0xdc
		for bit := 10; bit >= 0; bit-- {
			if x&(1<<bit) != 0 {
				value = apply(value^0x43, 173, [8]byte{57, 90, 38, 17, 179, 43, 121, 191}) ^ 0xa7
			} else {
				value = apply(value^0xec, 42, [8]byte{180, 157, 242, 98, 188, 107, 65, 238}) ^ 0xaf
			}
			if y&(1<<bit) != 0 {
				value = apply(value^0x3c, 213, [8]byte{168, 250, 222, 136, 21, 42, 54, 121}) ^ 0xb9
			} else {
				value = apply(value^0x90, 145, [8]byte{163, 250, 15, 211, 188, 9, 69, 219}) ^ 0x29
			}
		}
		permutation[i] = value ^ 0xdc
	}
	return
}
