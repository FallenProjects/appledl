package standalone

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/FallenProjects/appledl/internal/envelope"
)

// Private fixture paths and reference digests stay outside the repository.
// Digests were recorded from the removed generated loop before replacement.
func TestALACPortableFixtures(t *testing.T) {
	paths := filepath.SplitList(os.Getenv("ALAC_COMPARE_FIXTURES"))
	if len(paths) == 0 {
		t.Skip("private fixtures not configured")
	}
	type record struct {
		Fixture, Context, Size int
		Digest                 string
	}
	data, err := os.ReadFile(os.Getenv("ALAC_COMPARE_RESULTS"))
	if err != nil {
		t.Fatal("read reference digests", err)
	}
	var records []record
	if json.Unmarshal(data, &records) != nil || len(records) == 0 {
		t.Fatal("invalid reference digest set")
	}
	tested := 0
	for fi, path := range paths {
		blob, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("read fixture", err)
		}
		plain, err := envelope.Decode("AMBND001", blob, stateLimit)
		if err != nil {
			t.Fatal("read bundle", err)
		}
		var bundle struct {
			Contexts [][]byte `json:"contexts"`
		}
		if json.Unmarshal(plain, &bundle) != nil {
			t.Fatal("bundle JSON")
		}
		clear(plain)
		clear(blob)
		for ci, blob := range bundle.Contexts {
			plain, err := envelope.Decode("AMCTX001", blob, stateLimit)
			if err != nil {
				t.Fatal("read context", err)
			}
			var header struct {
				Binding [32]byte `json:"binding"`
			}
			if json.Unmarshal(plain, &header) != nil {
				t.Fatal("context JSON")
			}
			clear(plain)
			d, err := ImportALACGoDecryptor(context.Background(), blob, header.Binding)
			if err != nil {
				t.Fatal("migrate context", err)
			}
			compact, err := d.ExportContext(context.Background(), header.Binding)
			d.Close()
			if err != nil {
				t.Fatal("export migrated context", err)
			}
			d, err = ImportALACGoDecryptor(context.Background(), compact, header.Binding)
			clear(compact)
			if err != nil {
				t.Fatal("import compact context", err)
			}
			count := 0
			for _, r := range records {
				if r.Fixture != fi || r.Context != ci {
					continue
				}
				input := make([]byte, r.Size)
				for i := range input {
					input[i] = byte(i*13 + r.Size)
				}
				got, err := d.DecryptALACSample(context.Background(), input)
				if err != nil {
					t.Fatal("AES sample", err)
				}
				digest := sha256.Sum256(got)
				if hex.EncodeToString(digest[:]) != r.Digest {
					t.Fatalf("reference mismatch fixture=%d context=%d size=%d", fi, ci, r.Size)
				}
				count++
				tested++
			}
			d.Close()
			if count != 8 {
				t.Fatal("incomplete sample-size coverage")
			}
			t.Logf("fixture %d context %d: migration and AES match all 8 reference sizes", fi, ci)
		}
	}
	if tested != len(records) {
		t.Fatal("reference set includes untested contexts")
	}
}
