package scramble

import "github.com/FallenProjects/appledl/internal/mt19937"

// TableSuffix consumes the two words following Table. Each word requires a
// complete state update. The high word retains the format's fixed set bits.
func TableSuffix(state *mt19937.State) uint64 {
	state.Twist()
	hi := mt19937.Temper(state[128]) | 0xb9a7d9c9
	state.Twist()
	lo := mt19937.Temper(state[129])
	return uint64(hi)<<32 | uint64(lo)
}
