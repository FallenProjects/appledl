package scramble

import "github.com/FallenProjects/appledl/internal/mt19937"

// Table generates the protocol's 128-word lookup table and advances state.
// Every output uses a new full state update, selecting successive state words;
// this is deliberately different from consuming a sequential MT19937 stream.
func Table(state *mt19937.State) [128]uint32 {
	var table [128]uint32
	for i := range table {
		state.Twist()
		table[i] = mt19937.Temper(state[i])
	}
	for i := 0; i < 64; i += 4 {
		table[i] |= ^table[table[i]&0x3e] << 16
	}
	return table
}
