package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/mt19937"
	"github.com/FallenProjects/appledl/internal/scramble"
)

// generateTableSuffix preserves the old caller around the recovered algorithm.
func (m *Machine) generateTableSuffix(end, budget uint64) uint64 {
	const entry, finish = 0x194374, 0x196f24
	c, r, mem, base := &m.CPU, &m.CPU.R, &m.Memory, m.licenseBase
	if budget == 0 || m.Hook != nil || m.observer != nil || c.PC != base+entry ||
		end >= base+entry && end < base+finish || end >= base+0x12a748 && end < base+0x12d270 {
		return 0
	}
	sp := r[32]
	if sp < 0x60 || sp+0x1f5b8 < sp || rangesOverlap(sp-0x60, 0x1f618, base, 0x800000) ||
		r[3] != 0x3aa4aa95 || r[25] != base+0x75c4e0 || r[26] != sp+0x1ed88 || r[27] != base+0x12a748 ||
		r[28]+uint64(0xfffffffff26b5ca1) != base+0x762a64 || r[30] != 7 {
		return 0
	}
	if mem.Get(sp+0x12b0, 64) != base+0x760048 || mem.Get(sp+0x12e4, 32) != 7 ||
		mem.Get(sp+0x11a8, 64)+uint64(0xffffffff9d4406ea) != base+0x762a50 ||
		mem.Get(base+0x762a50, 32) != 128 || mem.Get(base+0x762a64, 32) != 128 {
		return 0
	}
	// The flattened helper dispatch and pointer encodings are inputs of the
	// remaining caller, not part of TableSuffix. Reject other helper layouts.
	for _, v := range [...][2]uint64{
		{0, 0x464c457f}, {0xdf0, 0x74}, {0xdf4, 0}, {0xdf8, 0xb8}, {0xdfc, 0},
		{0xe00, 0xc4}, {0xe04, 0x7c}, {0xe08, 0}, {0xe0c, 0xa4}, {0xe10, 0xec},
		{0xe18, 0}, {0xe1c, 0xa4}, {0xe20, 0x4c}, {0xe24, 0x74}, {0xe28, 0x90},
		{0xe2c, 0}, {0xe30, 0xc4}, {0xe34, 0xd8}, {0xe50, 0x174}, {0xe54, 0x84}, {0xe58, 0}, {0xe5c, 0xbc},
		{0xf760, 0x391c}, {0xf768, 0x34d3}, {0x15b64, 0x71f1}, {0x15b68, 0x309b},
		{0x2cc80, 0x1c}, {0x2cde8, 0x229c}, {0x2ce44, 0x1c30}, {0x34f74, 0x2d5e}, {0x34f78, 0x42ab},
		{0x357e4, 0x8bad}, {0x357e8, 0xaab0}, {0x399a4, 2}, {0x399b4, 0}, {0x399b8, 1}, {0x399bc, 2},
		{0x399e4, 1}, {0x399f4, 1}, {0x399f8, 2}, {0x399fc, 0},
	} {
		if mem.Get(base+v[0], 32) != v[1] {
			return 0
		}
	}
	for _, v := range [...][2]uint64{
		{0x75cf30, 0x750bea12}, {0x75d290, 0x7c1f20de}, {0x75d308, 0x0ede326f},
		{0x75e248, 0x1bed1edb}, {0x75e528, 0x3a10a0a3}, {0x75e650, 0x3d3a3c96},
		{0x75e990, 0xf760}, {0x75ead8, 0x15b60}, {0x75eb80, 0x357e0}, {0x75ebe0, 0x34f74}, {0x75fd80, 0x75c4e0},
	} {
		if mem.Get(base+v[0], 64) != base+v[1] {
			return 0
		}
	}
	data := mem.Slice(base+0x760048, 624*4)
	mem.Slice(sp-0x60, 0x1f618)
	mem.Slice(base+0x762a50, 4)
	mem.Slice(base+0x762a64, 4)
	var state mt19937.State
	defer clear(state[:])
	for i := range state {
		state[i] = binary.LittleEndian.Uint32(data[i*4:])
	}
	previous := state
	defer clear(previous[:])
	previous.Twist()
	suffix := scramble.TableSuffix(&state)
	high := suffix & 0xffffffff00000000
	intermediate := high ^ 0xca932938da09570e
	writeRandomState(data, &state)
	for lane, next := range previous[620:624] {
		matrix := uint32(0x630aa7ef)
		if next&1 != 0 {
			matrix = 0xfa021730
		}
		distant := state[392+lane]
		for _, v := range [...][2]uint32{
			{0, 0x80000000}, {1, 0x7ffffffe}, {2, 0x392ecd94}, {3, 0x9c9766cb}, {4, 0x2d41148a},
			{5, next}, {6, next}, {7, distant ^ matrix ^ 0x2d41148a}, {16, distant}, {17, next * 2},
		} {
			binary.LittleEndian.PutUint32(c.V[v[0]][lane*4:], v[1])
		}
	}
	for i, v := range [...]uint64{r[29], base + 0x196cb0, r[28], r[27], r[26], r[25], 1, 0xfffffffff26b5ca1, sp + 0x1f4c0, 129, intermediate, uint64(state[129])} {
		mem.Put(sp-0x60+uint64(i*8), v, 64)
	}
	for _, v := range [...][2]uint64{
		{0x1c70, 0x53a44643caacf69c}, {0x2068, 0xfa021730630aa7ef},
		{0x1f4c0, 0x4d00000fbc}, {0x1f4c8, sp + 0x1f3a0}, {0x1f520, 129}, {0x1f528, 0x13ff}, {0x1f5a8, sp + 0x1f4c0},
	} {
		mem.Put(sp+v[0], v[1], 64)
	}
	for _, v := range [...][2]uint64{
		{0x1a80, 129}, {0x1ae0, 0}, {0x2208, 130}, {0x1e030, 129}, {0x1f4f0, 1},
		{0x1f5a0, uint64((uint32(sp+0x1f5a0) ^ 0xa17fe893) * 0x3aa4aa95)}, {0x1f5b0, 0x154},
	} {
		mem.Put(sp+v[0], v[1], 32)
	}
	mem.Put(base+0x762a50, 130, 32)
	mem.Put(base+0x762a64, 130, 32)
	r[0], r[1], r[2], r[3], r[4] = 0xca932938da09570e, mem.Get(sp+0x1f4f8, 32), mem.Get(sp+0x1f4f4, 32), 0x13ff, mem.Get(sp+0x1f4e8, 64)
	r[5], r[6], r[7], r[8], r[9], r[10] = 129, 0xffffffffc2c95d4a, base+0x12afb0, 0x3d2bdddba992aba9, suffix^0x3d2bdddba992aba9, 0
	r[11], r[12], r[13], r[14], r[15] = base, 0x2a98, base+finish, base+0x196db0, high
	r[16], r[17], r[19], r[20], r[21] = base+0xdb0, sp+0x1cdf0, uint64(state[129]), intermediate, 129
	r[22], r[23], r[24], r[30] = sp+0x1f4c0, 0xfffffffff26b5ca1, 1, 7
	c.PC, c.NZCV = base+finish, 0x60000000
	return 1
}
