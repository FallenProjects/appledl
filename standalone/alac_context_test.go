package standalone

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"

	"github.com/FallenProjects/appledl/internal/envelope"
)

func TestALACPortableContextLifecycleAndBinding(t *testing.T) {
	d := newALACGoDecryptor(alacTestMaterial(t))
	defer d.Close()
	binding := sha256.Sum256([]byte("fixture-ciphertext-and-ordinal"))
	blob, err := d.ExportContext(context.Background(), binding)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(blob)
	if len(blob) > 1024 {
		t.Fatal("export retained encoded setup pages")
	}
	plain, err := envelope.Decode("AMCTX001", blob, stateLimit)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot alacCipherSnapshot
	if json.Unmarshal(plain, &snapshot) != nil || snapshot.Version != 2 || snapshot.Implementation != alacContextImplementation {
		t.Fatal("invalid export")
	}
	if bytes.Contains(plain, []byte(`"pages"`)) || bytes.Contains(plain, []byte(`"registers"`)) {
		t.Fatal("export retained machine state")
	}
	clear(plain)
	defer snapshot.destroy()
	clone, err := ImportALACGoDecryptor(context.Background(), blob, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Close()
	d.Close()
	input := alacTestHex(t, "7649abac8119b246cee98e9b12e9197d")
	want := alacTestHex(t, "6bc1bee22e409f96e93d7e117393172a")
	got, err := clone.DecryptALACSample(context.Background(), input)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("import did not survive source close", err)
	}
	wrong := binding
	wrong[0] ^= 1
	if c, err := ImportALACGoDecryptor(context.Background(), blob, wrong); err == nil {
		c.Close()
		t.Fatal("wrong binding accepted")
	}
	bad := bytes.Clone(blob)
	bad[len(bad)/2] ^= 1
	if c, err := ImportALACGoDecryptor(context.Background(), bad, binding); err == nil {
		c.Close()
		t.Fatal("corrupt context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ImportALACGoDecryptor(ctx, blob, binding); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled import accepted")
	}
	if _, err := clone.ExportContext(ctx, binding); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled export accepted")
	}
	if _, err := d.ExportContext(context.Background(), binding); err == nil {
		t.Fatal("closed export accepted")
	}
	if _, err := clone.ExportContext(context.Background(), [32]byte{}); err == nil {
		t.Fatal("empty binding accepted")
	}
}

func TestALACRejectMalformedCipherContext(t *testing.T) {
	binding := sha256.Sum256([]byte("context"))
	for _, mutate := range []func(*alacCipherSnapshot){
		func(s *alacCipherSnapshot) { s.Version = 3 },
		func(s *alacCipherSnapshot) { s.Implementation = "unsupported" },
		func(s *alacCipherSnapshot) { s.Key = s.Key[:15] },
		func(s *alacCipherSnapshot) { s.IV = s.IV[:15] },
		func(s *alacCipherSnapshot) { s.Key = append(s.Key, 0) },
		func(s *alacCipherSnapshot) { s.IV = append(s.IV, 0) },
	} {
		s := alacCipherSnapshot{Version: 2, Implementation: alacContextImplementation, Binding: binding, Key: make([]byte, 16), IV: make([]byte, 16)}
		mutate(&s)
		plain, err := json.Marshal(&s)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := envelope.Encode("AMCTX001", plain, stateLimit)
		if err != nil {
			t.Fatal(err)
		}
		if d, err := ImportALACGoDecryptor(context.Background(), blob, binding); err == nil {
			d.Close()
			t.Fatal("malformed context accepted")
		}
	}
}

func TestALACMissingSetupFailsClosed(t *testing.T) {
	var registers [32]uint64
	registers[31] = arenaBase + 0xe0000
	for _, read := range []func(uint64, uint64) []byte{
		func(uint64, uint64) []byte { return nil },
		func(_ uint64, size uint64) []byte { return make([]byte, size) },
	} {
		material, err := decodeALACSetup(registers, read)
		if err == nil || material != (alacAESMaterial{}) {
			t.Fatal("incomplete setup returned material")
		}
	}
}
