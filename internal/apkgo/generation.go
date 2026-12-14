package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/mt19937"
	"github.com/FallenProjects/appledl/internal/scramble"
)

// generateTable preserves the remaining caller while Table owns the algorithm.
func (m *Machine) generateTable(end, budget uint64) uint64 {
	const entry, finish = 0x193e28, 0x194374
	c, r, mem, base := &m.CPU, &m.CPU.R, &m.Memory, m.licenseBase
	if budget == 0 || m.Hook != nil || m.observer != nil || c.PC != base+entry ||
		end >= base+0x192ff4 && end < base+finish || end >= base+0x12a748 && end < base+0x12d270 {
		return 0
	}
	sp := r[32]
	if sp < 0x510 || sp+0x1f5b8 < sp || r[20] != 7 || r[22] != 0xffffffff8416734d || r[23] != 0x7be98238 ||
		r[25] != mem.Get(base+0x75fd80, 64) || r[26] != sp+0x1ed88 || r[27] != base+0x12a748 || r[28] != sp+0x1d8a0 {
		return 0
	}
	address, table := base+0x760048, base+0x762aac
	if rangesOverlap(sp-0x510, 0x1fac8, base, 0x800000) {
		return 0
	}
	for _, v := range [...][2]uint64{
		{0x12b0, address}, {0x12d8, base + 0x12a748}, {0x12e8, base + 0x760a10}, {0x12f8, base + 0x762a70},
		{0x1988, 0x13ff}, {0x1a58, 0}, {0x1a60, 0x2e2873d6}, {0x1d8a0, 0xeda9c72f74a177f0},
	} {
		if mem.Get(sp+v[0], 64) != v[1] {
			return 0
		}
	}
	for _, v := range [...][2]uint64{{0x12e4, 7}, {0x1980, 0x2ae7}, {0x1a40, 0x1628}, {0x1dcbc, 624}} {
		if mem.Get(sp+v[0], 32) != v[1] {
			return 0
		}
	}
	if mem.Get(sp+0x1160, 64)+uint64(0xfffffffff26b5ca1) != base+0x762a64 ||
		mem.Get(sp+0x11a8, 64)+uint64(0xffffffff9d4406ea) != base+0x762a50 ||
		mem.Get(base+0x762a64, 32) != 0 || mem.Get(base+0x760a10, 64) != 0 {
		return 0
	}
	for lane := range 4 {
		for _, v := range [...][2]uint64{{0x19d0, 0x28124777}, {0x19e0, 0xb966610f}, {0x19f0, 0x72ccc21c}, {0x1a00, 0x1312f74e}, {0x1a10, 0xcf67017d}, {0x1a20, 0x9ece02f8}, {0x1a30, 0x7ffffffe}} {
			if mem.Get(sp+v[0]+uint64(lane*4), 32) != v[1] {
				return 0
			}
		}
	}
	branches := base + 0xdb0
	for _, v := range [...][2]uint64{{0, 0}, {1, 0x70}, {2, 0x6c}, {3, 0x78}, {4, 0}, {5, 0xb8}, {9, 0}, {10, 0xac}, {11, 0x8c}, {12, 0x130}, {13, 0x1298}, {14, 0xdc}, {15, 0xa8}, {0x2aea, 0x34}} {
		if mem.Get(branches+v[0]*4, 32) != v[1] {
			return 0
		}
	}
	if mem.Get(base+0x2cc80, 32) != 0x1c || mem.Get(base+0x2cc80+0x59*4, 32) != 0x12d24c-0x12b698 || mem.Get(base+0x2cc80+0x71*4, 32) != 0x12d24c-0x12b61c {
		return 0
	}
	root := r[25]
	if root != base+0x75c4e0 {
		return 0
	}
	if mem.Get(root+0x171*8, 64)+uint64(0xffffffffda30bf65)+0x2e2873d6*4+uint64(0xffffffff475e30a8) != table {
		return 0
	}
	maskTable := mem.Get(root+0x1b6*8, 64) + uint64(0xffffffff83e478c2)
	falseTable := mem.Get(root+0x42e*8, 64) + uint64(0xffffffffc2c95d4a)
	wordTable := mem.Get(root+0x409*8, 64) + uint64(0xffffffffc66547cd)
	if maskTable != base+0x399a0 || falseTable != base+0x399e0 || wordTable != base+0x75e870 {
		return 0
	}
	for _, selector := range [...]uint32{109, 112} {
		var u, want uint32
		if selector == 109 {
			u = (selector ^ 0x559bc06b) * 0x22c6ac99
			want = 0xc78
		} else {
			u = selector ^ 0x0fd31dbd
			u = ((0x6a5b76a0 & (u << 1)) - u + 0x4ad244af) ^ 0x109a9979
			u *= 0x22c6ac99
			want = 0xffffee38
		}
		pointer := mem.Get(wordTable+uint64(selector)*8, 64)
		maskAddress := pointer + uint64(int64(int32(mem.Get(maskTable+uint64(u&7)*4, 32))))*4
		falseAddress := pointer + uint64(int64(int32(mem.Get(falseTable+uint64(u&7)*4, 32))))*4
		// Helper words must remain outside the state, output, and scratch writes.
		for _, at := range [...]uint64{maskAddress, falseAddress} {
			if at < base || at > base+0x760044 {
				return 0
			}
		}
		if uint32(mem.Get(falseAddress, 32))-(uint32(mem.Get(maskAddress, 32))^(u&0xffff)) != want {
			return 0
		}
	}
	data := mem.Slice(address, 624*4)
	output := mem.Slice(table, 128*4)
	// Validate every write mapping before changing state or scratch.
	mem.Slice(sp-0x60, 0x1f618)
	mem.Slice(base+0x760a10, 8)
	mem.Slice(base+0x762a50, 4)
	mem.Slice(base+0x762a64, 4)
	mem.Slice(base+0x762a70, 4)
	var state mt19937.State
	defer clear(state[:])
	for i := range state {
		state[i] = binary.LittleEndian.Uint32(data[i*4:])
	}
	// Reconstruct only the residual SIMD lanes required by the old continuation.
	// Keep that machine-specific detail out of the table API.
	previous := state
	defer clear(previous[:])
	var raw60 uint32
	for i := range 127 {
		previous.Twist()
		if i == 60 {
			raw60 = mt19937.Temper(previous[i])
		}
	}
	result := scramble.Table(&state)
	defer clear(result[:])
	selected := result[raw60&0x3e]
	if raw60&0x3e == 60 {
		selected = raw60
	}
	writeRandomState(data, &state)
	for i, v := range result {
		binary.LittleEndian.PutUint32(output[i*4:], v)
	}
	for lane, next := range previous[620:624] {
		matrix := uint32(0x74a177f0)
		if next&1 != 0 {
			matrix ^= 0x9908b0df
		}
		distant := state[392+lane]
		for _, v := range [...][2]uint32{{0, next}, {1, next}, {2, distant ^ matrix ^ 0x28124777}, {3, distant}, {4, next * 2}, {5, 0x80000000}, {6, 0x7ffffffe}, {7, 0x72ccc21c}, {16, 0xb966610f}, {17, 0x28124777}} {
			binary.LittleEndian.PutUint32(c.V[v[0]][lane*4:], v[1])
		}
	}
	for i, v := range [...]uint64{r[29], base + 0x194294, r[28], r[27], 0x13ff, root, r[24], r[23], r[22], 127, uint64(state[127]), sp + 0x1f4c0} {
		mem.Put(sp-0x60+uint64(i*8), v, 64)
	}
	for _, v := range [...][2]uint64{{0x1a58, 127}, {0x1a60, 0x2e287455}, {0x1d7c0, mem.Get(sp+0x1d7c0, 64) - 16}, {0x1e180, mem.Get(sp+0x1ae0, 64)}, {0x1f4c8, 0x13ff}, {0x1f520, sp + 0x1f498}, {0x1f528, 127}, {0x1f5a8, sp + 0x1f4c0}} {
		mem.Put(sp+v[0], v[1], 64)
	}
	for _, v := range [...][2]uint64{{0x1dcbc, 128}, {0x1f4c0, 0x16a4}, {0x1f4c4, 112}, {0x1f4f0, 0}, {0x1f5a0, uint64((uint32(sp+0x1f5a0) ^ 0xa17fe893) * 0x3aa4aa95)}, {0x1f5b0, 0xffffee38}} {
		mem.Put(sp+v[0], v[1], 32)
	}
	mem.Put(base+0x760a10, table, 64)
	mem.Put(base+0x762a50, 128, 32)
	mem.Put(base+0x762a64, 128, 32)
	mem.Put(base+0x762a70, 0xff, 32)
	r[0], r[1], r[2], r[3], r[4] = 0x13ff, mem.Get(sp+0x1f4f8, 32), sp+0x1cdf0, 0x3aa4aa95, mem.Get(sp+0x1f4e8, 64)
	r[5], r[6], r[7], r[8] = sp+0x1f498, 0xffffffffc2c95d4a, base+0x12b698, 60
	r[9], r[10], r[11], r[12] = table, table+256, uint64(result[60]), uint64(^selected)
	r[13], r[14], r[15], r[16] = table+127*4-uint64(0xffffffff475e30a8), 0xefc60000, mem.Get(sp+0x1160, 64), 0xfffffffff26b5ca1
	r[17], r[19], r[20], r[21] = 0x2e287456, sp+0x1f4c0, uint64(state[127]), 127
	r[26], r[28], r[30] = sp+0x1ed88, r[15], 7
	c.PC, c.NZCV = base+finish, 0x20000000
	return 1
}
