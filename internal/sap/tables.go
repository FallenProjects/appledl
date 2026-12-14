package sap

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
)

//go:embed byte-tables.bin
var byteData string

//go:embed word-tables.bin
var wordData string

//go:embed carry-masks.bin
var maskData string

//go:embed f2-tables.bin
var f2Data string

type tables struct {
	bytes [200][256]byte
	words [72][256]uint32
	masks [4]string
}

var loadTables = sync.OnceValues(func() (*tables, error) {
	for _, resource := range []struct {
		data string
		size int
		hash string
	}{
		{byteData, 51200, "a40bb580f1012b06b8b257926b76bb02ec98033f6399da2143c963d36dbe0aae"},
		{wordData, 73728, "6eeffb5e403a54a3b51baa67cf0b7abc23271da404fef4cae9e06c9753833340"},
		{maskData, 964, "f0396c6119faafecc811c33a61433faacbfb685d157f198da920183b240285d0"},
		{f2Data, 18432, "f811dd378e1e8e05a9d3697111c4fb1d4afe2acdf81a1fcde69fe231bc975876"},
	} {
		hash := sha256.Sum256([]byte(resource.data))
		if len(resource.data) != resource.size || hex.EncodeToString(hash[:]) != resource.hash {
			return nil, errors.New("invalid SAP algorithm tables")
		}
	}
	t := new(tables)
	for i := range t.bytes {
		copy(t.bytes[i][:], byteData[256*i:256*(i+1)])
	}
	for i := range t.words {
		for j := range t.words[i] {
			t.words[i][j] = binary.LittleEndian.Uint32([]byte(wordData[1024*i+4*j : 1024*i+4*j+4]))
		}
	}
	offset := 0
	for i, n := range [4]int{233, 239, 241, 251} {
		t.masks[i] = maskData[offset : offset+n]
		offset += n
	}
	return t, nil
})
