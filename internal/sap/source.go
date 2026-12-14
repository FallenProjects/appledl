package sap

import "errors"

var initialOrder = [16]int{13, 0, 11, 10, 6, 12, 15, 1, 5, 14, 2, 4, 3, 8, 9, 7}
var terminalOrder = [16]int{13, 4, 8, 9, 14, 1, 7, 15, 12, 2, 6, 0, 11, 3, 10, 5}

type expandedSource struct {
	material                    [576]byte
	auxiliary0, auxiliary1      [256]uint32
	cache2, cache3              []byte
	projectionMask              uint32
	selectors                   [16]byte
	initialCache, terminalCache [16]uint32
}

func linear(value byte, basis [8]byte, constant byte) byte {
	for bit, coefficient := range basis {
		if value&(1<<bit) != 0 {
			constant ^= coefficient
		}
	}
	return constant
}

func prepareSource(source [576]byte) (*expandedSource, error) {
	defer clear(source[:])
	var lengths [16][11]int
	for column := range 11 {
		bank := [3]int{0xe0, 0xf0, 0xc0}[column/4]
		moduli := [3][4]byte{{7, 27, 47, 77}, {9, 29, 49, 79}, {5, 25, 45, 75}}[column/4]
		for group := range 4 {
			at := 4*(column%4) + group
			value := source[0x30+at] ^ source[bank+at]
			for lane := range 4 {
				lengths[4*group+lane][column] = [4]int{3, 3, 5, 1}[value%moduli[lane]&3]
			}
		}
		cost := 0
		for _, row := range lengths {
			cost += row[column]
		}
		for row := int((source[0x31] ^ source[0xc1]) & 15); cost > 32; row = (row + 5) & 15 {
			cost -= lengths[row][column] - 1
			lengths[row][column] = 1
		}
	}
	s := new(expandedSource)
	for i := range 8 {
		value := source[0xe0+i] ^ source[0xf0+i]
		s.selectors[2*i], s.selectors[2*i+1] = value%7, value/7%7
	}
	size := int(source[0xfa]^source[0xca])<<8 | int(source[0xf3]^source[0xc3])
	if size == 0 {
		return nil, errors.New("invalid SAP inverse cache")
	}
	var seed uint32
	for _, pair := range [4][2]int{{0xea, 0xfa}, {0xe4, 0xf4}, {0xed, 0xfd}, {0xe6, 0xf6}} {
		seed = seed<<8 | uint32(source[pair[0]]^source[pair[1]])
	}
	state := seed
	var states [13]uint32
	for i := range states {
		state = uint32((uint64(state)*uint64(state) + 1) % 0xfffffffb)
		states[i] = state
	}
	mask := uint32(1) << (seed & 7)
	for lane := 1; lane < 4; lane++ {
		mask |= 1 << (uint32(8*lane) + (states[lane-1] & 7))
	}
	s.projectionMask = ^mask
	basis, header := states[3:11], states[11]
	state = states[12]
	cache := make([]byte, size)
	defer clear(cache)
	for i := range cache {
		cache[i] = source[(i+3*int(source[i%576])+2)%576] ^ 0xd6
	}
	var words [256]uint32
	defer clear(words[:])
	for i := range words {
		word := header ^ (state & mask)
		for bit := range 8 {
			if i&(1<<bit) != 0 {
				word ^= basis[bit]
			}
		}
		words[i] = word
		cache[(word & ^mask)%uint32(size)] = byte(i) ^ 0xd6
		value := state ^ 0x63
		correction := uint64(0)
		if i != 0 && state&0x80000000 != 0 {
			correction = 512
		}
		position := int((17*uint64(value>>4) + 3*uint64(value&15) + 176 + correction) % 576)
		state = 0
		for j := range 4 {
			state |= uint32(source[(position+j)%576]) << uint(8*j)
		}
	}
	for i, word := range words {
		s.auxiliary0[linear(byte(i), [8]byte{0x3c, 0x44, 0x73, 0xcc, 0x50, 0xba, 0x9e, 0xee}, 0)] = word ^ 0xd90b5d96
		s.auxiliary1[linear(byte(i), [8]byte{0x9f, 0x72, 0xe1, 0x3b, 0xdd, 0x31, 0x24, 0x8f}, 0)] = word ^ 0xaa8095ee
	}
	s.cache2, s.cache3 = make([]byte, size), make([]byte, size)
	for i, value := range cache {
		s.cache2[i] = linear(value, [8]byte{0xe3, 0x34, 0xda, 0x73, 0xb4, 0xa0, 0x4f, 0x2b}, 0xc0)
		s.cache3[i] = linear(value, [8]byte{0x1f, 0x35, 0x3b, 0xf7, 0xd9, 0xad, 0xd4, 0x93}, 0x47) ^ byte(i>>2)
	}
	operand := func(row, position, length, base, column int) byte {
		var key byte
		for j := range length {
			key ^= source[base+position+j] ^ padColumns[column][(position+j)%16] ^ padRows[column][row]
		}
		return key
	}
	for _, spec := range []struct {
		column, base int
		order        [16]int
		bias         uint32
		cache        *[16]uint32
	}{
		{10, 0x1a0, initialOrder, states[11] ^ 0xe62818fc, &s.initialCache},
		{0, 0x40, terminalOrder, 0xaf615514, &s.terminalCache},
	} {
		position := 0
		for row, slot := range spec.order {
			length := lengths[row][spec.column]
			if length != 1 {
				spec.cache[slot] = words[operand(row, position, length, spec.base, spec.column)] ^ spec.bias
			}
			position += length
		}
	}
	for _, pair := range [][2]int{{0x20, 0xf0}, {0x70, 0xe0}, {0x120, 0xd0}, {0x130, 0x220}, {0x140, 0x110}, {0x150, 0x100}, {0x160, 0x80}, {0x170, 0x120}, {0x180, 0x20}, {0x190, 0x90}, {0x1a0, 0x190}, {0x1b0, 0x230}, {0x1e0, 0xc0}, {0x1f0, 0x30}} {
		copy(s.material[pair[0]:pair[0]+16], source[pair[1]:pair[1]+16])
	}
	offsets := [16]int{2, 12, 6, 16, 0, 8, 22, 28, 4, 26, 18, 10, 20, 30, 24, 14}
	walk := 0
	for _, spec := range [9][3]int{{1, 0xa0, 0x200}, {2, 0x200, 0x1c0}, {3, 0x60, 0xc0}, {4, 0, 0}, {5, 0x1c0, 0x50}, {6, 0x130, 0x80}, {7, 0x1e0, 0xa0}, {8, 0x170, 0x30}, {9, 0x150, 0x100}} {
		column, base, destination := spec[0], spec[1], spec[2]
		position := 0
		for row := range 16 {
			length := lengths[row][column]
			key := operand(row, position, length, base, column)
			walk = (walk + base + position) % 576
			first := source[walk]
			walk = (walk + base + position + 1) % 576
			first += source[walk]
			at := destination + offsets[row]
			s.material[at], s.material[at+1] = first, key-first
			position += length
		}
	}
	return s, nil
}

func (s *expandedSource) clear() {
	clear(s.cache2)
	clear(s.cache3)
	*s = expandedSource{}
}
