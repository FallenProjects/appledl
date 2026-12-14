package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/scramble"
)

// scrambleTable adapts the pinned 336-byte table transform to ordinary slices.
func (m *Machine) scrambleTable(end, budget uint64) uint64 {
	const work = 1
	c, base := &m.CPU, m.licenseBase
	if budget < work || m.Hook != nil || m.observer != nil || c.R[9] != 0 ||
		end >= c.PC && end < base+0x19898c {
		return 0
	}
	seed := uint32(c.R[14])
	for lane := range 4 {
		if binary.LittleEndian.Uint32(c.V[1][lane*4:]) != seed ||
			binary.LittleEndian.Uint32(c.V[27][lane*4:]) != 16 {
			return 0
		}
		for group, register := range [...]int{2, 3, 4, 5} {
			if binary.LittleEndian.Uint32(c.V[register][lane*4:]) != uint32(group*4+lane) {
				return 0
			}
		}
	}
	for i := range 16 {
		if c.V[9][i] != byte(i*4) || c.V[26][i] != 0x93 {
			return 0
		}
		for group, register := range [...]int{29, 28, 30, 31} {
			want := byte(255)
			if i%4 == 0 {
				want = byte(group*4 + i/4)
			}
			if c.V[register][i] != want {
				return 0
			}
		}
	}
	data := m.Memory.Slice(c.R[15], 336)
	var tail [16]byte
	copy(tail[:], data[320:])
	defer clear(tail[:])
	scramble.Bytes(data, seed)
	finishTableVectors(c, tail, seed)
	c.R[0], c.R[1], c.R[9] = 0, 0x1000193, 0
	c.R[16] = binary.LittleEndian.Uint64(data[8:])
	c.R[17] = binary.LittleEndian.Uint64(data)
	c.arithmetic(2, ^uint64(2), 1, 64, true)
	c.PC = base + 0x19898c
	return work
}

// encodeTable adapts a complete recovered table-representation operation.
func (m *Machine) encodeTable(end, budget uint64) uint64 {
	const finish = 0x198a28
	c, r, mem, base := &m.CPU, &m.CPU.R, &m.Memory, m.licenseBase
	if budget == 0 || m.Hook != nil || m.observer != nil ||
		end >= c.PC && end < base+finish {
		return 0
	}
	sp := r[32]
	frame := sp + 0x1f660
	if frame < sp || frame&7 != 0 || r[29]-0xf0 != frame || r[28] != frame+8 {
		return 0
	}
	// Validate each contiguous input once, rather than repeating emulated loads
	// for individual lanes and bytes.
	if *(*[64]byte)(mem.Slice(sp+0x1a10, 64)) != [64]byte{
		0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
		4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0,
		8, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11, 0, 0, 0,
		12, 0, 0, 0, 13, 0, 0, 0, 14, 0, 0, 0, 15, 0, 0, 0,
	} || c.V[9] != [16]byte{0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60} ||
		c.V[26] != [16]byte{0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93, 0x93} ||
		c.V[27] != [16]byte{16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0} ||
		c.V[29] != [16]byte{0, 255, 255, 255, 1, 255, 255, 255, 2, 255, 255, 255, 3, 255, 255, 255} ||
		c.V[28] != [16]byte{4, 255, 255, 255, 5, 255, 255, 255, 6, 255, 255, 255, 7, 255, 255, 255} ||
		c.V[30] != [16]byte{8, 255, 255, 255, 9, 255, 255, 255, 10, 255, 255, 255, 11, 255, 255, 255} ||
		c.V[31] != [16]byte{12, 255, 255, 255, 13, 255, 255, 255, 14, 255, 255, 255, 15, 255, 255, 255} {
		return 0
	}
	address := r[12] + 0xf5a531510aa665f1
	if rangesOverlap(address, 336, frame, 16) ||
		rangesOverlap(address, 336, sp+0xfd8, 8) ||
		rangesOverlap(address, 336, sp+0x1a20, 16) {
		return 0
	}
	outputRef := mem.Get(sp+0xfd8, 64)
	if rangesOverlap(address, 336, outputRef, 8) || rangesOverlap(frame, 16, outputRef, 8) {
		return 0
	}
	output := mem.Get(outputRef, 64)
	if rangesOverlap(output+r[26]*8, 8, address, 336) ||
		rangesOverlap(output+r[26]*8, 8, frame, 16) {
		return 0
	}
	maskRef := mem.Get(base+0x75fd88, 64)
	lookupRef := mem.Get(base+0x75fd90, 64)
	mask := mem.Get(maskRef, 64) ^ 0xb02bb9f8dd5bcef6
	lookup := mem.Get(lookupRef, 64) ^ 0xdff7fae864ebc4f2
	// Bound the slice offered to the independent lookup algorithm. The original
	// instruction path remains available for sparse or unusual table layouts.
	if mask > 1<<20-4 || rangesOverlap(frame, 16, lookup, mask+4) ||
		rangesOverlap(frame, 8, lookupRef, 8) {
		return 0
	}
	first := mem.Get(mem.Get(sp+0x12f8, 64), 32) & mem.Get(sp+0x1a50, 32)
	initial := mem.Get(mem.Get(sp+0x12e8, 64), 64)
	seed := uint32(mem.Get(initial+uint64(int64(int32(first))), 32)) ^ 0x244d3246
	seed = scramble.Lookup(seed, uint32(mask), mem.Slice(lookup, mask+4))
	key := seed * 0x244d3246
	var scale [2]uint32
	for lane := range scale {
		scale[lane] = binary.LittleEndian.Uint32(c.V[8][lane*4:])
	}
	permuted := scramble.PermuteWord(address, key)
	encoded := scramble.MaskWord(permuted, key, scale)
	var polynomial uint64
	for lane := range 2 {
		polynomial |= uint64(key*(key+uint32(lane))^key) << uint(lane*32)
	}
	data := mem.Slice(address, 336)
	// Validate all destinations before changing the machine.
	frameData := mem.Slice(frame, 16)
	outputData := mem.Slice(output+r[26]*8, 8)
	var tail [16]byte
	copy(tail[:], data[320:])
	defer clear(tail[:])
	transformSeed := seed ^ uint32(address)*0x244d3246
	scramble.Bytes(data, transformSeed)
	finishTableVectors(c, tail, transformSeed)
	binary.LittleEndian.PutUint64(frameData, polynomial)
	binary.LittleEndian.PutUint64(frameData[8:], encoded^polynomial)
	binary.LittleEndian.PutUint64(outputData, encoded+0x0a5aceaef5599a0f)
	clear(c.V[0][:])
	clear(c.V[1][:])
	binary.LittleEndian.PutUint64(c.V[0][:], encoded^polynomial)
	binary.LittleEndian.PutUint64(c.V[1][:], permuted)
	index := func(i uint32) uint64 { return uint64(((key + i) ^ key) * 0x1000193 % i) }
	r[0], r[1], r[2], r[3], r[4] = 0, 0x1000193, 0, 0, 0
	r[5], r[6], r[7] = frame-0x80, 0x244d3246, frame
	r[9], r[10], r[11] = encoded+0x0a5aceaef5599a0f, 0x0a5aceaef5599a0f, output
	r[12], r[13], r[14], r[15] = index(5), index(3), uint64(byte(address>>uint(index(7)*8))), frame-0x80
	r[16], r[17] = binary.LittleEndian.Uint64(data[8:]), binary.LittleEndian.Uint64(data)
	c.arithmetic(2, ^uint64(2), 1, 64, true)
	c.PC = base + finish
	return 1
}

// finishTableVectors reconstructs only boundary scratch values; it executes no
// translated operations and reads no reference output.
func finishTableVectors(c *CPU, tail [16]byte, seed uint32) {
	for lane := range 4 {
		binary.LittleEndian.PutUint32(c.V[1][lane*4:], seed)
	}
	for group, productRegister := range [...]int{16, 7, 18, 20} {
		for lane := range 4 {
			i := group*4 + lane
			position := uint32(320 + i)
			product := position*position - seed*seed
			masked := uint32(tail[i]) ^ seed
			mixed := masked ^ product
			binary.LittleEndian.PutUint32(c.V[group+2][lane*4:], position+16)
			binary.LittleEndian.PutUint32(c.V[productRegister][lane*4:], product)
			if group < 3 {
				register := [...]int{19, 17, 21}[group]
				binary.LittleEndian.PutUint32(c.V[register][lane*4:], masked)
			}
			binary.LittleEndian.PutUint32(c.V[group+22][lane*4:], mixed)
			c.V[6][i] = byte(mixed) * 0x93
		}
	}
}
