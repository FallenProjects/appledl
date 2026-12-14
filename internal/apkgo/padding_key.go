package apkgo

import (
	"encoding/binary"

	"github.com/FallenProjects/appledl/internal/mt19937"
)

// initializePaddingRandom adapts the remaining caller to ordinary Go state mixing.
func (m *Machine) initializePaddingRandom(end, budget uint64) uint64 {
	const entry, finish = 0x1e2dd8, 0x1e32c4
	base := m.licenseBase
	c, r, mem := &m.CPU, &m.CPU.R, &m.Memory
	if budget == 0 || m.Stop || m.Hook != nil || m.observer != nil ||
		end >= base+0x1e2d00 && end < base+finish || end >= base+0x12a748 && end < base+0x12d274 ||
		c.PC != base+entry || r[14] != 0x3aa4aa95 || r[21] != 624 || r[24] != 7 || r[25] != 1 || r[26] != 623 || r[27] != base+0x12a748 || r[28] != 0 {
		return 0
	}
	sp, address := r[32], r[13]
	if sp < 0x510 || sp+0x1f5b8 < sp || address+624*4 < address || rangesOverlap(sp-0x510, 0x1fac8, base, 0x800000) || mem.Get(sp+0x12b0, 64) != address ||
		mem.Get(sp+0x12d8, 64) != base+0x12a748 || mem.Get(sp+0x12e4, 32) != 7 || mem.Get(sp+0x1284, 32) != 3 ||
		int32(uint32(mem.Get(sp+0x1ac0, 32))&0x78cf3acb-0x2a8c) < -4 {
		return 0
	}
	branches := base + 0xdb0
	for _, b := range [...][2]int64{{0x2a85, 0x8c}, {0x2a87, 0x4c}, {0x2a88, 0x64}, {0x2a8b, 0x4c}, {0x2a8c, 0x3cc}, {0x2a8a, 0x5c}, {0x2a92, -0x28c}, {0x2a93, -0x138}, {0x2a94, 0xb0}} {
		if uint32(mem.Get(branches+uint64(b[0])*4, 32)) != uint32(b[1]) {
			return 0
		}
	}
	for _, b := range [...][2]uint64{{0x1a90, 0x4c}, {0x1aa0, 0x8c}, {0x1ab0, uint64(0xfffffd74)}} {
		index := mem.Get(sp+b[0], 32)
		if index > 0x10000 || mem.Get(branches+index*4, 32) != b[1] {
			return 0
		}
	}
	if mem.Get(base+0x2cc80, 32) != 0x1c || mem.Get(base+0x2cc80+0x59*4, 32) != 0x12d24c-0x12b698 || mem.Get(base+0x2cc80+0x5a*4, 32) != 0x12d24c-0x12afb0 {
		return 0
	}
	keyAddress, feedbackAddress := mem.Get(sp+0x1ae0, 64), mem.Get(sp+0x1ad0, 64)
	if keyAddress+16 < keyAddress || feedbackAddress+16 < feedbackAddress || rangesOverlap(address, 624*4, keyAddress, 16) {
		return 0
	}
	for _, w := range [...][2]uint64{{address, 624 * 4}, {keyAddress, 16}} {
		for _, rd := range [...][2]uint64{{sp - 0x510, 0x510}, {sp + 0x1284, 4}, {sp + 0x12b0, 0x38}, {sp + 0x1a58, 0x90}, {sp + 0x1f4c0, 0xb8}, {sp + 0x1f5a0, 0x18}, {feedbackAddress, 16}, {base, 0x760048}, {base + 0x760048 + 624*4, 0x800000 - 0x760048 - 624*4}} {
			if rangesOverlap(w[0], w[1], rd[0], rd[1]) {
				return 0
			}
		}
	}
	for _, scratch := range [...][2]uint64{{sp - 0x510, 0x510}, {sp + 0x1f4c0, 0xb8}, {sp + 0x1f5a0, 0x18}} {
		if rangesOverlap(feedbackAddress, 16, scratch[0], scratch[1]) {
			return 0
		}
	}
	root := mem.Get(base+0x75fd80, 64)
	maskTable := mem.Get(root+0x1b6*8, 64) + uint64(0xffffffff83e478c2)
	falseTable := mem.Get(root+0x42e*8, 64) + uint64(0xffffffffc2c95d4a)
	trueTable := mem.Get(root+0x14a*8, 64) + uint64(0xffffffff8af7afae)
	wordTable := mem.Get(root+0x409*8, 64) + uint64(0xffffffffc66547cd)
	for _, test := range [...][3]uint32{{107, 0x138, 0xd4}, {31, 0xfffffda4, 0xbc}, {21, 0xffffff40, 0xd4}} {
		selector := test[0]
		var u uint32
		if selector == 107 {
			u = selector ^ 0x0fd31dbd
			u = ((0x6a5b76a0 & (u << 1)) - u + 0x4ad244af) ^ 0x109a9979
		} else {
			u = (selector - (0x30aa742e & (selector << 1)) + 0x18553a17) ^ 0x4dcefa7c
		}
		u *= 0x22c6ac99
		pointer := mem.Get(wordTable+uint64(selector)*8, 64)
		maskAddress := pointer + uint64(int64(int32(mem.Get(maskTable+uint64(u&7)*4, 32))))*4
		falseAddress := pointer + uint64(int64(int32(mem.Get(falseTable+uint64(u&7)*4, 32))))*4
		trueAddress := pointer + uint64(int64(int32(mem.Get(trueTable+uint64(u&7)*4, 32))))*4
		for _, rd := range [...][2]uint64{{root, 0x42f * 8}, {maskTable, 32}, {falseTable, 32}, {trueTable, 32}, {wordTable, 108 * 8}, {maskAddress, 4}, {falseAddress, 4}, {trueAddress, 4}} {
			if rd[0]+rd[1] < rd[0] {
				return 0
			}
			for _, w := range [...][2]uint64{{address, 624 * 4}, {keyAddress, 16}, {sp - 0x510, 0x510}, {sp + 0x1f4c0, 0xb8}, {sp + 0x1f5a0, 0x18}} {
				if rangesOverlap(w[0], w[1], rd[0], rd[1]) {
					return 0
				}
			}
		}
		mask := uint32(mem.Get(maskAddress, 32))
		if uint32(mem.Get(falseAddress, 32))-(mask^(u&0xffff)) != test[1] || uint32(mem.Get(trueAddress, 32))-(mask^(u>>16)) != test[2] {
			return 0
		}
	}
	data := mem.Slice(address, 624*4)
	mem.Slice(keyAddress, 16)
	mem.Slice(sp-0x60, 0x60)
	mem.Slice(sp+0x1f4c0, 0xb8)
	mem.Slice(sp+0x1f5a0, 0x18)
	var state mt19937.State
	var key, feedback [4]uint32
	defer clear(state[:])
	defer clear(key[:])
	defer clear(feedback[:])
	for i := range state {
		state[i] = binary.LittleEndian.Uint32(data[i*4:])
	}
	for i := range key {
		key[i] = uint32(mem.Get(keyAddress+uint64(i*4), 32))
		feedback[i] = uint32(mem.Get(feedbackAddress+uint64(i*4), 32))
	}
	feedback[0] = uint32(feedbackAddress)
	previousCounter := uint32(mem.Get(sp+0x1a58, 64))
	state.MixPaddingKey(key, feedback, previousCounter)
	for i, v := range state {
		binary.LittleEndian.PutUint32(data[i*4:], v)
	}
	for i, v := range [...]uint64{r[29], base + 0x1e3218, 0, base + 0x12a748, 623, 1, address, r[23], sp + 0x1f4c0, 2, 1, base + 0x12afb0} {
		mem.Put(sp-0x60+uint64(i*8), v, 64)
	}
	for _, p := range [...][2]uint64{{0x1f4c8, sp + 0x1f1f0}, {0x1f520, 2}, {0x1f528, 623}, {0x1f5a8, sp + 0x1f4c0}} {
		mem.Put(sp+p[0], p[1], 64)
	}
	for _, p := range [...][2]uint64{{0x1f4c0, 0xfbc}, {0x1f4c4, 21}, {0x1f4f0, 1}, {0x1f5a0, uint64((uint32(sp+0x1f5a0) ^ 0xa17fe893) * 0x3aa4aa95)}, {0x1f5b0, 0xffffff40}} {
		mem.Put(sp+p[0], p[1], 32)
	}
	r[0], r[1], r[2], r[3] = feedbackAddress, mem.Get(sp+0x1f4f8, 32), mem.Get(sp+0x1f4f4, 32), 623
	r[4], r[5], r[6], r[7] = mem.Get(sp+0x1f4e8, 64), 2, 0xffffffffc2c95d4a, base+0x12afb0
	r[8], r[9], r[10], r[11], r[12] = uint64(state[0]), uint64(-previousCounter), base+0x1e30f4, 0x2a87, 0x28e5
	r[13], r[14], r[15], r[16], r[17] = address, 0x3aa4aa95, trueTable, mem.Get(sp+0x1f518, 64), wordTable
	r[19], r[20], r[21], r[22] = base+0x12afb0, 7, 0, sp+0x1f4c0
	r[24], r[25], r[26], r[27], r[28], r[30] = address, 2, 623, base+0x12a748, 0, base+0x1e3218
	c.PC, c.NZCV = base+finish, 0x60000000
	return 1
}
