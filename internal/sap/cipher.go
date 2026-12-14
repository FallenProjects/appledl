package sap

type sessionCipher struct {
	tables         *tables
	projectionMask uint32
	selectors      [16]byte
	auxiliary      [256]uint32
	initial        [16][256]byte
	terminal       [16][256]uint32
	terminalCache  []byte
	seeds          [7]byte
	roundWords     [9][4]uint32
	roundKeys      [9][16]byte
	carryFrames    [3][4]byte
	laneKeys       [16]uint32
	nonlinear      [8][16]*[256]byte
}

var terminalDestinations = [16]int{13, 5, 10, 2, 14, 1, 11, 8, 6, 9, 0, 15, 4, 7, 3, 12}

func newCipher(input [576]byte) (*sessionCipher, error) {
	t, err := loadTables()
	if err != nil {
		return nil, err
	}
	s, err := prepareSource(input)
	if err != nil {
		return nil, err
	}
	defer s.clear()
	m := &s.material
	c := &sessionCipher{tables: t, projectionMask: s.projectionMask, selectors: s.selectors, auxiliary: s.auxiliary0}
	pairWord := func(at, mask int) uint32 {
		var word uint32
		for j := range 4 {
			word |= uint32(m[at+j]^m[0x120+(mask+j)%16]) << uint(8*j)
		}
		return word
	}
	initial, terminal := s.initialCache, s.terminalCache
	for row, slot := range initialOrder {
		if initial[slot] == 0 {
			initial[slot] = pairWord(0x180+4*row, 4*(row%4)) ^ 0xe62818fc
		}
	}
	for row, slot := range terminalOrder {
		if terminal[slot] == 0 {
			offset := 0
			if row >= 13 {
				offset = 8
			} else if row >= 5 {
				offset = 4
			}
			terminal[slot] = pairWord(0x130+4*row+offset, 4*row+offset) ^ 0xaf615514
		}
	}
	var initialField [16]byte
	for i := range initialField {
		left, right := (3*i+7)%16, (11*i+2)%16
		initialField[i] = ((m[0x1e0+left] ^ m[0x70+left]) - (m[0x20+right] ^ m[0x70+right])) ^ 0x2d
	}
	c.seeds = [7]byte{m[0x1f2] ^ m[0x72], m[0x1f7] ^ m[0x1e7], 0x24, m[0x1eb] ^ m[0x2b], m[0x75] ^ m[0x1f5], 0x11, m[0x23] ^ m[0x73]}
	for row := range 9 {
		var physical [4]uint32
		for column := range 4 {
			i := 4*row + 36*column
			physical[column] = pairWord(0x130+i, i) + 0x2186d6ff
		}
		c.roundWords[8-row] = [4]uint32{physical[1], physical[3], physical[0], physical[2]}
	}
	pairs := [16][2]int{{0, 1}, {8, 9}, {22, 23}, {28, 29}, {20, 21}, {30, 31}, {24, 25}, {14, 15}, {2, 3}, {12, 13}, {6, 7}, {16, 17}, {4, 5}, {26, 27}, {18, 19}, {10, 11}}
	for round, offset := range [9]int{0x100, 0x30, 0xa0, 0x80, 0x50, 0, 0xc0, 0x1c0, 0x200} {
		for lane, pair := range pairs {
			c.roundKeys[round][lane] = m[offset+pair[0]] + m[offset+pair[1]]
		}
	}
	for slot := range 16 {
		mask := (m[0x1f0+slot] ^ m[0x70+slot]) + (m[0x20+slot] ^ m[0x70+slot])
		for i, value := range t.bytes[40+(79*slot)%144] {
			c.terminal[slot][i] = s.auxiliary0[value^mask]
		}
	}
	for slot := range 16 {
		cacheSlot := (5 * slot) % 16
		i := (13 * cacheSlot) % 16
		mask := ((m[0x1e0+i] ^ m[0x70+i]) - (m[0x20+i] ^ m[0x70+i])) ^ 0xfe
		for value := range 256 {
			word := s.auxiliary1[value^0x2d] ^ initial[initialOrder[slot]]
			index := ((word ^ 0x4ca88d12) & s.projectionMask) % uint32(len(s.cache2))
			c.initial[slot][value] = t.bytes[184+(9*cacheSlot)%16][s.cache2[index]^mask]
		}
	}
	var fieldWords [4]uint32
	for i, j := range [4]int{2, 0, 3, 1} {
		fieldWords[i] = c.roundWords[3][j] + 0xde792901
	}
	var updatedField [16]byte
	for i, value := range initialField {
		updatedField[i] = value ^ t.masks[i%4][fieldWords[i/4]%uint32(len(t.masks[i%4]))] ^ [4]byte{0xf6, 0x19, 0x50, 0x8e}[i%4]
	}
	for i, j := range [4]int{0, 2, 11, 12} {
		c.carryFrames[0][i] = initialField[j]
	}
	for i, j := range [4]int{6, 1, 3, 14} {
		c.carryFrames[1][i] = updatedField[j]
	}
	for i, j := range [4]int{8, 9, 13, 15} {
		c.carryFrames[2][i] = updatedField[j]
	}
	c.terminalCache = make([]byte, len(s.cache3))
	for i, value := range s.cache3 {
		c.terminalCache[i] = value ^ byte(i>>2) ^ 0xfa
	}
	coefficientOrder := [16]int{3, 1, 6, 8, 10, 4, 0, 12, 7, 2, 13, 5, 14, 15, 9, 11}
	for lane, destination := range terminalDestinations {
		c.laneKeys[lane] = terminal[coefficientOrder[lane]] ^ s.auxiliary0[updatedField[destination]^0x2d] ^ 0xaf615514
	}
	keyOrder := [16]int{12, 0, 1, 8, 5, 7, 9, 4, 2, 14, 11, 13, 3, 10, 15, 6}
	for stage := range 8 {
		for lane, position := range [16]int{4, 0, 15, 8, 11, 9, 7, 12, 14, 2, 5, 3, 13, 6, 1, 10} {
			round := ([16]int{2, 4, 8, 3, 7, 2, 6, 1, 5, 0, 4, 8, 3, 7, 2, 6}[position] + 2*stage) % 9
			c.nonlinear[stage][keyOrder[lane]] = &t.bytes[40+16*round+position]
		}
	}
	return c, nil
}

// encrypt applies the SAP session's 16-byte block transform. The seventeenth
// byte in each round carries a dependency between groups of mixing lanes.
func (c *sessionCipher) encrypt(block [16]byte) [16]byte {
	var masked [16]byte
	for i, value := range block {
		masked[i] = value ^ 0x2d
	}
	var state [17]byte
	for i, destination := range [16]int{4, 5, 1, 13, 15, 0, 9, 8, 16, -1, 12, 10, 11, 3, 2, 14} {
		if destination >= 0 {
			state[destination] = c.initial[i][masked[i]]
		}
	}
	state[6] = state[4] ^ state[14] ^ state[15]
	state[7] = state[6] ^ c.initial[9][masked[9]]
	var carries [3]byte
	for i, frame := range c.carryFrames {
		offset := 4 * i
		value := (frame[0] ^ 0x2d) + (masked[offset] ^ [3]byte{0x20, 0x26, 0x28}[i]) - (frame[1] ^ 0x2d)
		value ^= masked[offset+1] ^ 0x2d
		value += (frame[2] ^ 0x2d) - (masked[offset+2] ^ 0x2d)
		carries[i] = (value ^ frame[3] ^ 0x2d) + (masked[offset+3] ^ 0x2d)
	}
	var slices [9][17]byte
	for i := range 17 {
		slices[0][i] = ((masked[(3+7*i)%16] ^ 0x2d) + byte(i)) ^ 0x2d
	}
	slices[8] = slices[0]
	for stage := range 9 {
		carry := carries[stage/4]
		previous := slices[[9]int{8, 0, 0, 1, 1, 1, 4, 2, 2}[stage]]
		key := c.roundKeys[stage]
		accumulators := c.roundWords[stage]
		for i := range accumulators {
			accumulators[i] += 0xde792901
		}
		accumulators[0] ^= 0x96588d1f
		indexSources := [16]int{15, 5, 2, 10, 11, 7, 9, 13, 4, 3, 12, 8, 16, 0, 1, 14}
		firstTables := [16]int{28, 39, 50, 61, 28, 39, 50, 61, 56, 67, 6, 17, 56, 67, 6, 17}
		for lane := range 16 {
			index := state[indexSources[lane]] ^ key[lane]
			if lane == 5 {
				index ^= state[6]
			}
			accumulators[lane/4] ^= c.tables.words[(firstTables[lane]-16*stage+144)%72][index]
		}
		var mixed [17]byte
		columns := [17]int{1, 3, 1, 2, 3, 3, 2, 3, -1, 0, 2, 0, 0, 2, 1, 0, 1}
		shifts := [17]uint{24, 0, 8, 0, 8, 24, 24, 16, 0, 8, 8, 16, 0, 16, 0, 24, 16}
		masks := [17]byte{0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0x2d, 0, 0xa0, 0x2d, 0x75, 0x32, 0, 0x2d, 0xbb, 0x2d}
		for position := range 17 {
			if position != 8 {
				mixed[position] = byte(accumulators[columns[position]]>>shifts[position]) ^ masks[position]
			}
		}
		mixed[8] = previous[16] ^ previous[8] ^ byte(accumulators[0]>>16) ^ 0x75 ^ state[9] ^ key[6] ^ carry
		mixed[13] ^= mixed[8]
		if stage == 8 {
			return c.finish(mixed)
		}
		slices[stage] = mixed
		state = [17]byte{}
		destinations := [14]int{0, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		order := [14]int{9, 6, 1, 0, 5, 3, 14, 7, 12, 2, 15, 11, 4, 8}
		inputs := [14]int{9, 16, 2, 3, 10, 15, 11, 5, 14, 7, 6, 0, 12, 1}
		for lane, destination := range destinations {
			state[destination] = c.nonlinear[stage][order[lane]][mixed[inputs[lane]]^0x2d]
		}
		state[1] = c.nonlinear[stage][10][mixed[8]^mixed[13]]
		state[6] = carry ^ state[3] ^ state[4] ^ state[5]
		state[7] = state[6] ^ c.nonlinear[stage][13][mixed[4]^0x2d]
	}
	panic("unreachable SAP cipher round")
}

func (c *sessionCipher) finish(mixed [17]byte) [16]byte {
	coupled := mixed[8] ^ mixed[13]
	left := (((mixed[12] ^ 0x31) + 0x6a) ^ 0x2d) - 0x80
	middle := (mixed[14] ^ 0xd2) + 0x4c + left
	middle = ((middle ^ mixed[13]) + 1) ^ 0x7e
	mixing := middle + (mixed[15] ^ 0x2d)
	var result [16]byte
	for i, selector := range c.selectors {
		result[i] = c.seeds[selector]
	}
	for lane, position := range [16]int{4, 10, -1, 7, 11, 2, 0, 1, 16, 9, 3, 6, 12, 5, 15, 14} {
		index := coupled
		if position >= 0 {
			index = mixed[position] ^ 0x2d
		}
		word := c.terminal[terminalDestinations[lane]][index]
		if position < 0 {
			word ^= c.auxiliary[coupled^mixing] ^ c.auxiliary[mixing] ^ c.auxiliary[coupled] ^ c.auxiliary[0]
		}
		word ^= c.laneKeys[lane]
		result[terminalDestinations[lane]] ^= c.terminalCache[(word&c.projectionMask)%uint32(len(c.terminalCache))]
	}
	for i := range result {
		result[i] ^= 0x2d
	}
	return result
}

func (c *sessionCipher) clear() {
	clear(c.terminalCache)
	*c = sessionCipher{}
}
