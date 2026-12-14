package mt19937

import "errors"

// PaddingSeed contains the inputs to one padding-stream initialization. Key
// words are, in order, the last random word, microseconds, seconds and the
// preceding random word. Feedback includes the caller's allocation identity
// in word zero and its three buffer words in the remaining positions.
type PaddingSeed struct {
	Seed          uint32
	Key, Feedback [4]uint32
}

// PaddingGenerator holds the padding stream between calls. Its zero value
// requests initialization on the first word. Like State, it reproduces the
// existing protocol and must not be used as a source of secrets.
type PaddingGenerator struct {
	State          State
	Index, Counter uint32
}

// ErrPaddingSeedRequired means an uninitialized stream has no seed provider.
var ErrPaddingSeedRequired = errors.New("padding stream requires seed material")

// Next returns a tempered word, requesting fresh material only when Counter
// is zero. If initialization fails, the generator is left unchanged.
// A counter above 0x13ff still produces one word before resetting to zero;
// initialization occurs on the following call.
func (g *PaddingGenerator) Next(initialize func() (PaddingSeed, error)) (uint32, error) {
	if g.Counter == 0 {
		if initialize == nil {
			return 0, ErrPaddingSeedRequired
		}
		input, err := initialize()
		if err != nil {
			clear(input.Key[:])
			clear(input.Feedback[:])
			return 0, err
		}
		g.State.Seed(input.Seed)
		g.State.MixPaddingKey(input.Key, input.Feedback, 0)
		clear(input.Key[:])
		clear(input.Feedback[:])
		g.Index = uint32(len(g.State))
	}
	word := g.State.NextPaddingWord(&g.Index)
	if g.Counter > 0x13ff {
		g.Counter = 0
	} else {
		g.Counter++
	}
	return word, nil
}

// Fill writes nonzero padding in reverse order, reseeding as necessary. An
// empty destination consumes no words or seed material. If initialization
// fails, the returned count identifies the already written suffix; the prefix
// is untouched. The corresponding stream state remains, so the caller can
// retry filling dst[:len(dst)-n] once seed material becomes available.
func (g *PaddingGenerator) Fill(dst []byte, initialize func() (PaddingSeed, error)) (n int, err error) {
	return fillPadding(dst, func() (uint32, error) { return g.Next(initialize) })
}
