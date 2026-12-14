package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/mt19937"
)

// initializeTableRandom preserves the remaining translated caller's boundary.
// The state mixing itself uses ordinary arrays and has no machine dependency.
func (m *Machine) initializeTableRandom(end, budget uint64) uint64 {
	const entry, finish = 0x193750, 0x193db0
	c, r, mem, base := &m.CPU, &m.CPU.R, &m.Memory, m.licenseBase
	if budget == 0 || m.Hook != nil || m.observer != nil ||
		end >= base+0x193690 && end < base+finish ||
		end >= base+0x12a748 && end < base+0x12d274 ||
		c.PC != base+entry || r[16] != 0x2123fb1f || r[19] != 0x3aa4aa95 ||
		r[21] != 0x034b7bf9+624 || r[22] != 7 ||
		r[23] != 0x31e7705d || r[24] != 0x57615a64 || r[27] != base+0x12a748 {
		return 0
	}
	sp, address, keyAddress := r[32], r[15], r[20]
	if sp < 0x510 || sp+0x1f5b8 < sp || address+624*4 < address || keyAddress+16 < keyAddress ||
		mem.Get(sp+0x12b0, 64) != address || mem.Get(sp+0x12d8, 64) != r[27] ||
		mem.Get(sp+0x12e4, 32) != 7 || mem.Get(sp+0x1a58, 64) != 0 ||
		uint32(mem.Get(sp+0x1a90, 32)) != uint32(2*((0x2aef^0xae733992)&0x7fffffff)) ||
		mem.Get(sp+0x1a80, 32)|0x8c9 != 0x2aef {
		return 0
	}
	branches := base + 0xdb0
	for i, offset := range [...]int32{
		-0x428, 0xc4, 0x34, 0xfc, 0xa0, 0x184, 0x5c, 0x6c, 0x60, 0, 0x60, 0x34,
		-0x3d8, 0x50, 0x2c8, 0x54, 0x498, 0x30, -0x1b8, -0x1e8, -0x184, -0x1b4, -0x3bc, 0x40,
		0x1f0, 0xe4, 0x298, 0x58, 0x90,
	} {
		if uint32(mem.Get(branches+uint64(0x2ae8+i)*4, 32)) != uint32(offset) {
			return 0
		}
	}
	for _, branch := range [...][2]uint64{{0x1a70, 0x2c}, {0x1aa0, 0x30}} {
		index := mem.Get(sp+branch[0], 32)
		if index > 0x10000 || mem.Get(branches+index*4, 32) != branch[1] {
			return 0
		}
	}
	if mem.Get(base+0x2cc80, 32) != 0x1c ||
		mem.Get(base+0x2cc80+0x59*4, 32) != 0x12d24c-0x12b698 ||
		mem.Get(base+0x2cc80+0x5a*4, 32) != 0x12d24c-0x12afb0 {
		return 0
	}
	feedbackAddress := mem.Get(sp+0x1ae0, 64)
	if address != base+0x760048 || feedbackAddress+16 < feedbackAddress || rangesOverlap(address, 624*4, keyAddress, 16) {
		return 0
	}
	// State and keys must not change the helper's input, scratch or tables.
	for _, write := range [...][2]uint64{{address, 624 * 4}, {keyAddress, 16}} {
		for _, read := range [...][2]uint64{
			{sp - 0x60, 0x60}, {sp + 0x12b0, 0x38}, {sp + 0x1a58, 0x90},
			{sp + 0x1f4c0, 0xb8}, {sp + 0x1f5a0, 0x18}, {feedbackAddress, 16}, {base, 0x760048}, {base + 0x760048 + 624*4, 0x800000 - 0x760048 - 624*4},
		} {
			if rangesOverlap(write[0], write[1], read[0], read[1]) {
				return 0
			}
		}
	}
	if rangesOverlap(feedbackAddress, 16, sp-0x60, 0x60) ||
		rangesOverlap(feedbackAddress, 16, sp+0x1f4c0, 0xb8) ||
		rangesOverlap(feedbackAddress, 16, sp+0x1f5a0, 0x18) {
		return 0
	}
	root := mem.Get(base+0x75fd80, 64)
	maskTable := mem.Get(root+0x1b6*8, 64) + uint64(0xffffffff83e478c2)
	falseTable := mem.Get(root+0x42e*8, 64) + uint64(0xffffffffc2c95d4a)
	wordTable := mem.Get(root+0x409*8, 64) + uint64(0xffffffffc66547cd)
	// The observed comparison operands always select the false branch.
	// Decode its destination once per selector instead of calling the helper.
	var finalMask uint64
	for _, selector := range [...]uint32{60, 51, 23} {
		var u, want uint32
		if selector == 23 {
			u = selector ^ 0x0fd31dbd
			u = ((0x6a5b76a0 & (u << 1)) - u + 0x4ad244af) ^ 0x109a9979
			want = 0x178
		} else {
			u = (selector - (0x30aa742e & (selector << 1)) + 0x18553a17) ^ 0x4dcefa7c
			want = 0x1c8
			if selector == 51 {
				want = 0xf0
			}
		}
		u *= 0x22c6ac99
		pointer := mem.Get(wordTable+uint64(selector)*8, 64)
		maskAddress := pointer + uint64(int64(int32(mem.Get(maskTable+uint64(u&7)*4, 32))))*4
		falseAddress := pointer + uint64(int64(int32(mem.Get(falseTable+uint64(u&7)*4, 32))))*4
		for _, region := range [...][2]uint64{{root, 0x42f * 8}, {maskTable, 32}, {falseTable, 32}, {wordTable, 61 * 8}, {maskAddress, 4}, {falseAddress, 4}} {
			if region[0]+region[1] < region[0] {
				return 0
			}
			for _, write := range [...][2]uint64{{address, 624 * 4}, {keyAddress, 16}, {sp - 0x60, 0x60}, {sp + 0x1f4c0, 0xb8}, {sp + 0x1f5a0, 0x18}} {
				if rangesOverlap(write[0], write[1], region[0], region[1]) {
					return 0
				}
			}
		}
		maskWord := mem.Get(maskAddress, 32)
		if uint32(mem.Get(falseAddress, 32))-(uint32(maskWord)^(u&0xffff)) != want {
			return 0
		}
		if selector == 23 {
			finalMask = maskWord
		}
	}
	data, keyData := mem.Slice(address, 624*4), mem.Slice(keyAddress, 16)
	// Validate all write mappings before committing any state.
	mem.Slice(sp-0x60, 0x60)
	mem.Slice(sp+0x1f4c0, 0xb8)
	mem.Slice(sp+0x1f5a0, 0x18)
	var state mt19937.State
	var keys, feedback [4]uint32
	defer clear(state[:])
	defer clear(keys[:])
	defer clear(feedback[:])
	for i := range state {
		state[i] = binary.LittleEndian.Uint32(data[i*4:])
	}
	for i := range keys {
		keys[i] = binary.LittleEndian.Uint32(keyData[i*4:])
	}
	feedback[0] = uint32(mem.Get(sp+0x1ad0, 32))
	for i := 1; i < 4; i++ {
		feedback[i] = (0x2aef ^ 0xae733992) ^ uint32(mem.Get(feedbackAddress+uint64(i)*4, 32))
	}
	state.MixKey(keys, feedback)
	writeRandomState(data, &state)
	// All four key words are XORed an even number of times and end unchanged.
	for i, value := range [...]uint64{r[29], base + 0x193cc4, r[28], base + 0x12a748, 0x3ebc12fc, 0, 0x57615a65, 0x31e7705d, 7, 0x71151a7b, 0x71151a7d, sp + 0x1f4c0} {
		mem.Put(sp-0x60+uint64(i*8), value, 64)
	}
	for _, patch := range [...][2]uint64{{0x1f4c8, 0x71151a7d}, {0x1f520, sp + 0x1f200}, {0x1f528, 0x71151a7b}, {0x1f5a8, sp + 0x1f4c0}} {
		mem.Put(sp+patch[0], patch[1], 64)
	}
	for _, patch := range [...][2]uint64{{0x1f4c0, 0x16a4}, {0x1f4c4, 23}, {0x1f4f0, 0}, {0x1f5a0, uint64((uint32(sp+0x1f5a0) ^ 0xa17fe893) * 0x3aa4aa95)}, {0x1f5b0, 0x178}} {
		mem.Put(sp+patch[0], patch[1], 32)
	}
	r[0], r[1], r[2], r[3] = sp+0x1f5a0, mem.Get(sp+0x1f4f8, 32), mem.Get(sp+0x1f4f4, 32), 0x71151a7b
	r[4], r[5], r[6], r[7] = mem.Get(sp+0x1f4e8, 64), sp+0x1f200, 0xffffffffc2c95d4a, base+0x12b698
	a := uint32(sp + 0x1f5a0)
	r[8] = uint64((((a | 0x51b7857d) - a + (a & 0xae487a80)) ^ 0xf0c86dee) * 0x3aa4aa95)
	r[9], r[10], r[11], r[12] = 0x80000000, 0x80000000, 0xf0c86dee, finalMask
	r[13], r[14], r[15], r[16], r[17] = falseTable, falseTable, address, mem.Get(sp+0x1f518, 64), wordTable
	r[19], r[20], r[21], r[22] = sp+0x1f4c0, 7, 0x71151a7b, 7
	r[23], r[24], r[25], r[26] = 0x31e7705d, 0x57615a65, 0, 0x3ebc12fb
	r[27], r[30] = base+0x12a748, base+0x193cc4
	c.PC, c.NZCV = base+finish, 0x60000000
	return 1
}
