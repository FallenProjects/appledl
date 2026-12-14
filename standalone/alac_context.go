package standalone

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/FallenProjects/appledl/internal/envelope"
)

const alacContextImplementation = "aes-128-cbc:v2"
const legacyALACContextImplementation = "6053ef094762a6462812a441d44771574375c11f0ef540a735b86f922725f924:1bfbac-1c4598:v1"

// The version-1 schema is accepted only for migration. Its pages are read as
// encoded setup data, then discarded; no instructions or machine state run.
type alacContextPage struct {
	Address uint64 `json:"address"`
	Data    []byte `json:"data"`
}
type alacContextSnapshot struct {
	Version        int               `json:"version"`
	Implementation string            `json:"implementation"`
	Binding        [32]byte          `json:"binding"`
	Buffer         uint64            `json:"buffer"`
	Registers      [32]uint64        `json:"registers"`
	Zero           bool              `json:"zero"`
	StackLow       uint64            `json:"stack_low"`
	StackHigh      uint64            `json:"stack_high"`
	Pages          []alacContextPage `json:"pages"`
}

func (*alacContextSnapshot) String() string   { return "alacContextSnapshot{redacted}" }
func (*alacContextSnapshot) GoString() string { return "alacContextSnapshot{redacted}" }
func (s *alacContextSnapshot) destroy() {
	for _, p := range s.Pages {
		clear(p.Data)
	}
	*s = alacContextSnapshot{}
}

func validALACContext(s *alacContextSnapshot) bool {
	if s.Version != 1 || s.Implementation != legacyALACContextImplementation || s.Binding == [32]byte{} ||
		s.Buffer < heapBase || s.Buffer > heapLimit-alacSampleCapacity ||
		s.StackHigh != arenaBase+0xf0000 || s.StackLow < s.StackHigh-256*1024 ||
		s.StackLow >= s.StackHigh || s.StackLow%16 != 0 || s.Registers[31] != s.StackLow || len(s.Pages) == 0 || len(s.Pages) > 4096 {
		return false
	}
	pages := make(map[uint64]bool, len(s.Pages))
	for _, p := range s.Pages {
		a := p.Address
		if a%4096 != 0 || len(p.Data) != 4096 || pages[a] || !(a >= 0x10000000 && a < 0x50000000 || a >= arenaBase && a < heapLimit) {
			return false
		}
		pages[a] = true
	}
	return true
}

type alacCipherSnapshot struct {
	Version        int      `json:"version"`
	Implementation string   `json:"implementation"`
	Binding        [32]byte `json:"binding"`
	Key            []byte   `json:"key"`
	IV             []byte   `json:"iv"`
}

func (*alacCipherSnapshot) String() string   { return "alacCipherSnapshot{redacted}" }
func (*alacCipherSnapshot) GoString() string { return "alacCipherSnapshot{redacted}" }
func (s *alacCipherSnapshot) destroy() {
	clear(s.Key)
	clear(s.IV)
	*s = alacCipherSnapshot{}
}

// ExportContext exports the licensed AES key and IV with a corruption checksum.
// binding identifies the exact ciphertext layout and context ordinal. The blob
// is private bearer material; its checksum provides no encryption. Caller owns it.
func (d *ALACGoDecryptor) ExportContext(ctx context.Context, binding [32]byte) ([]byte, error) {
	select {
	case d.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-d.gate }()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d.material == nil {
		return nil, errors.New("Go ALAC decrypter is closed")
	}
	if binding == [32]byte{} {
		return nil, errors.New("invalid ALAC context binding")
	}
	s := alacCipherSnapshot{Version: 2, Implementation: alacContextImplementation, Binding: binding,
		Key: append([]byte(nil), d.material.key[:]...), IV: append([]byte(nil), d.material.iv[:]...)}
	defer s.destroy()
	plain, err := json.Marshal(&s)
	defer clear(plain)
	if err != nil {
		return nil, errors.New("cannot encode ALAC context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return envelope.Encode("AMCTX001", plain, stateLimit)
}

// ImportALACGoDecryptor restores a detached AES worker. It also migrates old
// encoded setup exports. binding must match the export. Close when finished.
func ImportALACGoDecryptor(ctx context.Context, blob []byte, binding [32]byte) (*ALACGoDecryptor, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := errors.New("invalid ALAC context, binding, implementation")
	if binding == [32]byte{} {
		return nil, invalid
	}
	plain, err := envelope.Decode("AMCTX001", blob, stateLimit)
	if err != nil {
		return nil, invalid
	}
	defer clear(plain)
	var header struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(plain, &header) != nil {
		return nil, invalid
	}
	var material alacAESMaterial
	defer func() { material = alacAESMaterial{} }()
	switch header.Version {
	case 2:
		var s alacCipherSnapshot
		defer s.destroy()
		if json.Unmarshal(plain, &s) != nil || s.Implementation != alacContextImplementation || s.Binding != binding || len(s.Key) != 16 || len(s.IV) != 16 {
			return nil, invalid
		}
		copy(material.key[:], s.Key)
		copy(material.iv[:], s.IV)
	case 1:
		var s alacContextSnapshot
		defer s.destroy()
		if json.Unmarshal(plain, &s) != nil || !validALACContext(&s) || s.Binding != binding {
			return nil, invalid
		}
		pages := make(map[uint64][]byte, len(s.Pages))
		for _, p := range s.Pages {
			pages[p.Address] = p.Data
		}
		material, err = decodeALACSetup(s.Registers, func(address, size uint64) []byte {
			result := make([]byte, size)
			for i := range result {
				at := address + uint64(i)
				page := pages[at&^uint64(4095)]
				if page == nil {
					return nil
				}
				result[i] = page[at&4095]
			}
			return result
		})
		if err != nil {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return newALACGoDecryptor(material), nil
}
