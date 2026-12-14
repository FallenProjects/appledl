package sap

import "encoding/binary"

func deriveF2(key, input [16]byte) [16]byte {
	var encoded [16]byte
	for i, value := range key {
		encoded[i] = f2Data[256*i+int(value)]
	}
	var words [14]uint32
	defer clear(words[:])
	for i := range 4 {
		words[i] = binary.BigEndian.Uint32(encoded[4*i:])
	}
	for i, step := range expansion {
		var word uint32
		for _, j := range step.selection {
			word ^= words[j]
		}
		word = (word<<8 | word>>24) ^ step.whitening
		for position := range 4 {
			shift := uint(24 - 8*position)
			words[4+i] |= uint32(f2Data[4096+256*position+int(byte(word>>shift))]) << shift
		}
	}
	var additions [11][16]byte
	defer clear(additions[:])
	for i, row := range keySelections {
		for j, selection := range row {
			var word uint32
			for _, k := range selection.words {
				word ^= words[k]
			}
			value := byte(word >> selection.shift)
			if selection.linear >= 0 {
				value = f2Data[17408+256*selection.linear+int(value)]
			}
			additions[i][j] = value ^ selection.whitening
		}
	}
	state := additions[0]
	for position, value := range input {
		state[entryPositions[position]] ^= f2Data[5120+256*position+int(value)]
	}
	for round, row := range mainRouting {
		output := additions[round+1]
		for position, routing := range row {
			offset := 13312 + 4*(256*routing.table+int(state[position]))
			word := binary.LittleEndian.Uint32([]byte(f2Data[offset : offset+4]))
			for i, destination := range routing.destinations {
				output[destination] ^= byte(word >> uint(24-8*i))
			}
		}
		state = output
	}
	output := additions[10]
	for position, value := range state {
		output[finalPositions[position]] ^= f2Data[9216+256*position+int(value)]
	}
	for i := range output {
		output[i] ^= 0x2d
	}
	return output
}
