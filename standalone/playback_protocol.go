package standalone

import (
	"context"
	"encoding/binary"
	"errors"
)

// playbackOperation identifies a CoreLSKD request. The protocol uses big-endian
// 64-bit words, including the movie ID. Pointer output slots remain little-endian.
type playbackOperation uint32

const (
	playbackMovieID          playbackOperation = 0x3560154a
	playbackCreateSPC        playbackOperation = 0x9985b955
	playbackValidateExchange playbackOperation = 0x423d3148
	playbackFreeBuffer       playbackOperation = 0xa7b36319
	playbackCanProcessCKC    playbackOperation = 0x4850ad0f
	playbackProcessCKC       playbackOperation = 0xc84dc4a3
	playbackValidateContext  playbackOperation = 0x68df9ab6
	playbackDisposeContext   playbackOperation = 0x63d44750
	playbackDisposeExchange  playbackOperation = 0x597bc40c
)

// statusName preserves the operation names exposed by StatusError before the
// storeapi wrappers were removed from playback.
func (op playbackOperation) statusName() string {
	switch op {
	case playbackMovieID:
		return "Qhl17oSYJtCJIxM"
	case playbackCreateSPC:
		return "sWBoEyhXQd6FTiLw"
	case playbackValidateExchange:
		return "PqUfoAiCUu"
	case playbackFreeBuffer:
		return "Ud5PNQt99i"
	case playbackCanProcessCKC:
		return "ZZUDP2EEn9tLDQ"
	case playbackProcessCKC:
		return "C956s6fM"
	case playbackValidateContext:
		return "jSNXSLgDwR"
	case playbackDisposeContext:
		return "N8pdwAfn"
	case playbackDisposeExchange:
		return "JE2f6WCx"
	default:
		return "playback"
	}
}

func (p *PlaybackExchange) invoke(ctx context.Context, op playbackOperation, args ...uint64) error {
	code, err := p.call(ctx, op, args...)
	if err != nil {
		return err
	}
	if code != 0 {
		return &StatusError{Operation: op.statusName(), Code: code}
	}
	return nil
}

// call replaces storeapi's packet wrappers; the licensing dispatcher itself
// still uses the CoreLSKD image. Callers hold p.gate, including during cleanup.
func (p *PlaybackExchange) call(ctx context.Context, op playbackOperation, args ...uint64) (int32, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(args) > 10 {
		return 0, errors.New("playback request has too many arguments")
	}
	version := uint64(1)
	if op == playbackCreateSPC {
		version = 4
	}
	var packet [13 * 8]byte
	binary.BigEndian.PutUint64(packet[:], uint64(1+len(args)))
	binary.BigEndian.PutUint64(packet[16:], version)
	for i, arg := range args {
		binary.BigEndian.PutUint64(packet[24+8*i:], arg)
	}
	// This reserved scratch area sits above the main thread's downward-growing
	// stack. It avoids changing the licensing allocator or retaining packet data.
	const address = arenaBase + 0xf0100
	v := p.vm
	v.write(address, packet[:])
	defer func() {
		clear(packet[:])
		v.write(address, packet[:])
	}()
	code, err := v.call(ctx, "BBdyFX9JObVXUh8aGhB0aD3", 1, uint64(op), address)
	if err != nil || code != 0 {
		return code, err
	}
	response := v.read(address, 24)
	defer clear(response)
	if binary.BigEndian.Uint64(response) != 1 || binary.BigEndian.Uint64(response[8:]) != 0 {
		return 0, errors.New("invalid playback response header")
	}
	return int32(binary.BigEndian.Uint64(response[16:])), nil
}
