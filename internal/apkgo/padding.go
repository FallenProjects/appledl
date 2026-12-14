package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/mt19937"
)

// fillPadding preserves the remaining caller around the recovered padding algorithm.
func (m *Machine) fillPadding(end, budget uint64) uint64 {
	base := m.licenseBase
	c, r, mem := &m.CPU, &m.CPU.R, &m.Memory
	sp, output, count := r[32], r[30], r[12]&0xffff
	if !m.paddingBoundaryValid(end, budget) {
		return 0
	}
	var stream mt19937.PaddingGenerator
	defer clear(stream.State[:])
	data := mem.Slice(base+0x760048, 624*4)
	for i := range stream.State {
		stream.State[i] = binary.LittleEndian.Uint32(data[i*4:])
	}
	stream.Index = uint32(mem.Get(base+0x762a50, 32))
	previousCounter := mem.Get(base+0x762a64, 32)
	stream.Counter = uint32(previousCounter)
	remaining, lastRemaining, calls := int(count), int(count), 0
	var word uint32
	result := make([]byte, count)
	defer clear(result)
	unsupported := false
	mt19937.Padding(result, func() uint32 {
		if unsupported {
			return 0
		}
		if calls > 0 {
			for shift := 0; shift < 32; shift += 8 {
				if byte(word>>shift)^0x63 != 0 {
					remaining--
				}
			}
		}
		lastRemaining = remaining
		previousCounter = uint64(stream.Counter)
		var err error
		word, err = stream.Next(nil)
		if err != nil {
			// Seed acquisition still belongs to the surrounding caller. No
			// machine state or output is committed if this span needs it.
			unsupported = true
			return 0
		}
		calls++
		return word
	})
	if unsupported {
		return 0
	}
	copy(mem.Slice(output, count), result)
	for i, w := range stream.State {
		binary.LittleEndian.PutUint32(data[i*4:], w)
	}
	last := uint64(stream.State[stream.Index-1])
	mem.Put(base+0x762a50, uint64(stream.Index), 32)
	mem.Put(base+0x762a64, uint64(stream.Counter), 32)
	for i, v := range [...]uint64{r[29], base + 0x1e3678, r[28], base + 0x12a748, 623, sp + 0x1bc98, r[24], sp + 0x1e300, sp + 0x1f4c0, previousCounter, last, base + 0x12afb0} {
		mem.Put(sp-0x60+uint64(i)*8, v, 64)
	}
	scratch := sp + 0x2720 + r[15]
	scratch += uint64((uint32(scratch) + 1) << 4 & 32)
	for _, patch := range [...][2]uint64{
		{0x19c8, scratch + 16}, {0x19d0, mem.Get(sp+0x1c8a0, 64)},
		{0x1a60, output}, {0x1ad0, mem.Get(sp+0x2530, 64)}, {0x1ae0, scratch},
		{0x1e300, 0x9908b0df00000000}, {0x1f4c8, sp + 0x1f1e0},
		{0x1f520, previousCounter}, {0x1f528, 0x13ff}, {0x1f5a8, sp + 0x1f4c0},
	} {
		mem.Put(sp+patch[0], patch[1], 64)
	}
	branch := uint64(0xfffff348)
	if previousCounter > 0x13ff {
		branch = 0xf4
	}
	for _, patch := range [...][2]uint64{
		{0x1a80, uint64(lastRemaining)}, {0x1d1b4, uint64(stream.Index)},
		{0x1f4c0, 0xfbc}, {0x1f4c4, 19}, {0x1f4f0, 1},
		{0x1f5a0, uint64((uint32(sp+0x1f5a0) ^ 0xa17fe893) * 0x3aa4aa95)},
		{0x1f5b0, branch},
	} {
		mem.Put(sp+patch[0], patch[1], 32)
	}
	r[0], r[1], r[2], r[3], r[4] = 0x3aa4aa95, base+0x1e27bc, 0x31, base+0x1e29f4, 0xc6
	r[5], r[6], r[7], r[8] = previousCounter, 0xffffffffc2c95d4a, base+0x12afb0, base+0x1e3754
	r[9], r[10], r[11], r[12] = mem.Get(sp+0x1e1c8, 64), mem.Get(sp+0x19d0, 64), mem.Get(sp+0x1d7c0, 64), base+0xdb0
	r[13], r[14], r[15], r[16], r[17] = 0, 1, 0, 0xfffffffff26b5ca1, 0
	r[19], r[20], r[21], r[22] = base+0x12afb0, last, 0x2a73, sp+0x1f4c0
	r[25], r[27], r[30] = sp+0x1bc98, base+0x12a748, output
	c.PC, c.NZCV = base+0x1e3754, 0x60000000
	return 1
}

func (m *Machine) paddingBoundaryValid(end, budget uint64) bool {
	base := m.licenseBase
	c, r, mem := &m.CPU, &m.CPU.R, &m.Memory
	if budget == 0 || m.Hook != nil || m.observer != nil || m.Stop || c.PC != base+0x1e2844 ||
		end >= base+0x1e2844 && end < base+0x1e3754 ||
		end >= base+0x12a748 && end < base+0x12d274 {
		return false
	}
	sp, output, count := r[32], r[30], r[12]&0xffff
	if sp < 0x510 || sp+0x1f5b8 < sp || output == 0 || count == 0 || output+count < output ||
		rangesOverlap(sp-0x510, 0x1fac8, base, 0x800000) {
		return false
	}
	// Only exclude stack locations that the initialized caller reads or writes.
	for _, region := range [...][2]uint64{
		{sp - 0x510, 0x510}, {sp + 0x11a8, 8}, {sp + 0x12b0, 0x38},
		{sp + 0x19c8, 0x120}, {sp + 0x2530, 8}, {sp + 0x1c8a0, 8},
		{sp + 0x1d1b4, 4}, {sp + 0x1d7c0, 8}, {sp + 0x1e1c8, 8},
		{sp + 0x1e300, 8}, {sp + 0x1f4c0, 0xf8},
	} {
		if rangesOverlap(output, count, region[0], region[1]) {
			return false
		}
	}
	// One caller writes a fixed 37-byte image buffer; other image destinations remain unsupported.
	if rangesOverlap(output, count, base, 0x800000) && (output != base+0x748070 || count != 37) {
		return false
	}
	for _, want := range [...][2]uint64{
		{0, 0x3aa4aa95}, {1, base + 0x1e27bc}, {2, 0x31}, {3, base + 0x1e29f4}, {4, 0xc6},
		{8, base + 0x1e2844},
		{13, 0}, {14, 0x2a73}, {16, 0xaf4c}, {17, sp + 0x1cdf0},
		{19, 0xffffd59e}, {20, 0xffff853f}, {21, 0x2a73}, {23, sp + 0x1e300},
		{25, sp + 0x1bc98}, {26, 623}, {27, base + 0xdb0},
	} {
		if r[want[0]] != want[1] {
			return false
		}
	}
	if r[28]+uint64(0xfffffffff26b5ca1) != base+0x762a64 ||
		mem.Get(sp+0x11a8, 64)+uint64(0xffffffff9d4406ea) != base+0x762a50 ||
		mem.Get(sp+0x12b0, 64) != base+0x760048 || mem.Get(sp+0x12d8, 64) != base+0x12a748 ||
		mem.Get(sp+0x12e4, 32) != 7 {
		return false
	}
	// Seed acquisition remains with the caller. Expired counters can still
	// produce one word; a later request for initialization discards local work.
	counter := mem.Get(base+0x762a64, 32)
	if counter == 0 {
		return false
	}
	for _, want := range [...][2]uint64{
		{0x19e0, (7 + 0x13f8) ^ 0x3983}, {0x19f0, 0xffffec00}, {0x1a00, 7 + 0x1df3563a},
		{0x1a10, 7 + 0x13f8}, {0x1a70, 0x1628},
	} {
		if mem.Get(sp+want[0], 32) != want[1] {
			return false
		}
	}
	// All branch offsets used by the initialized caller are pinned inputs.
	for i, want := range [...]int32{0xd8, 0x34, 0xf44, 0x50, 0x50, 0xd10, 0, 0x84, 0x5c, -0x50, 0x34, 0x200, 0x88, 0, 0x60, 0xc0, 0x94, 0x48, 0, 0x54, 0x8c, -0xd20, 0x34, 0, 0xc8, 0x9c, 0x2c, 0x134, 0x7c, 0x8c, 0x5c, 0x4c, 0x64} {
		if uint32(mem.Get(base+0xb750+uint64(i)*4, 32)) != uint32(want) {
			return false
		}
	}
	for _, branch := range [...][2]uint64{{0, 0x1c}, {0x71, 0x12d24c - 0x12b61c}, {0x5a, 0x12d24c - 0x12afb0}} {
		if mem.Get(base+0x2cc80+branch[0]*4, 32) != branch[1] {
			return false
		}
	}
	root := mem.Get(base+0x75fd80, 64)
	inside := func(at, size uint64) bool {
		return at >= base && at-base <= 0x800000 && size <= 0x800000-(at-base) && !rangesOverlap(at, size, output, count)
	}
	if !inside(root, 0x42f*8) {
		return false
	}
	mask := mem.Get(root+0x1b6*8, 64) + uint64(0xffffffff83e478c2)
	branch := mem.Get(root+0x42e*8, 64) + uint64(0xffffffffc2c95d4a)
	expiredBranch := mem.Get(root+0x14a*8, 64) + uint64(0xffffffff8af7afae)
	words := mem.Get(root+0x409*8, 64) + uint64(0xffffffffc66547cd)
	if !inside(mask, 32) || !inside(branch, 32) || !inside(expiredBranch, 32) || !inside(words, 26*8) {
		return false
	}
	for _, selector := range [...]uint32{25, 19} {
		u := (selector ^ 0x559bc06b) * 0x22c6ac99
		want := uint32(0x1e32fc - 0x1e2a78)
		if selector == 19 {
			u = ((selector - (0x30aa742e & (selector << 1)) + 0x18553a17) ^ 0x4dcefa7c) * 0x22c6ac99
			want = 0xfffff348
		}
		ptr := mem.Get(words+uint64(selector)*8, 64)
		ma := ptr + uint64(int64(int32(mem.Get(mask+uint64(u&7)*4, 32))))*4
		ba := ptr + uint64(int64(int32(mem.Get(branch+uint64(u&7)*4, 32))))*4
		if !inside(ma, 4) || !inside(ba, 4) || uint32(mem.Get(ba, 32))-(uint32(mem.Get(ma, 32))^(u&0xffff)) != want {
			return false
		}
		if selector == 19 {
			ea := ptr + uint64(int64(int32(mem.Get(expiredBranch+uint64(u&7)*4, 32))))*4
			if !inside(ea, 4) || uint32(mem.Get(ea, 32))-(uint32(mem.Get(ma, 32))^(u>>16)) != 0xf4 {
				return false
			}
		}
	}
	mem.Slice(sp-0x60, 0x1f618)
	mem.Slice(output, count)
	mem.Slice(base+0x760048, 624*4)
	return true
}
