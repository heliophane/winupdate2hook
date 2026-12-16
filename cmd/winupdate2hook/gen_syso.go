//go:build ignore

// Generates rsrc_windows_amd64.syso and rsrc_windows_arm64.syso embedding
// winupdate2hook.exe.manifest as an RT_MANIFEST (ID 1, lang 1033) COFF resource.
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

const (
	coffMachineAMD64 = 0x8664
	coffMachineARM64 = 0xAA64

	relocAMD64Addr32NB = 0x0003
	relocARM64Addr32NB = 0x0002

	imageScnCntInitializedData = 0x00000040
	imageScnMemRead            = 0x40000000
	imageSymClassStatic        = 3

	rtManifest   = 24
	manifestID   = 1
	langEnglishUS = 1033
)

func main() {
	manifest, err := os.ReadFile("winupdate2hook.exe.manifest")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read manifest: %v\n", err)
		os.Exit(1)
	}
	manifest = bytes.ReplaceAll(manifest, []byte("\r\n"), []byte("\n"))
	if len(manifest) == 0 {
		fmt.Fprintln(os.Stderr, "manifest is empty")
		os.Exit(1)
	}

	targets := []struct {
		outFile   string
		machine   uint16
		relocType uint16
	}{
		{"rsrc_windows_amd64.syso", coffMachineAMD64, relocAMD64Addr32NB},
		{"rsrc_windows_arm64.syso", coffMachineARM64, relocARM64Addr32NB},
	}

	for _, t := range targets {
		data := buildManifestSYSO(t.machine, t.relocType, manifest)
		if err := os.WriteFile(t.outFile, data, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", t.outFile, err)
			os.Exit(1)
		}
		fmt.Printf("generated %s (%d bytes)\n", t.outFile, len(data))
	}
}

func buildManifestSYSO(machine, relocType uint16, manifest []byte) []byte {
	const (
		headerSize  = 20
		secHdrSize  = 40
		relocSize   = 10
		dataEntryAt = 0x48
		payloadAt   = 0x58
	)

	paddedLen := (len(manifest) + 3) &^ 3
	rsrc := make([]byte, payloadAt+paddedLen)

	// Level 1 directory (type = RT_MANIFEST) -> Level 2 at 0x18.
	binary.LittleEndian.PutUint16(rsrc[0x0E:], 1)
	binary.LittleEndian.PutUint32(rsrc[0x10:], rtManifest)
	binary.LittleEndian.PutUint32(rsrc[0x14:], 0x80000018)

	// Level 2 directory (id = 1) -> Level 3 at 0x30.
	binary.LittleEndian.PutUint16(rsrc[0x26:], 1)
	binary.LittleEndian.PutUint32(rsrc[0x28:], manifestID)
	binary.LittleEndian.PutUint32(rsrc[0x2C:], 0x80000030)

	// Level 3 directory (lang = 1033) -> IMAGE_RESOURCE_DATA_ENTRY at 0x48.
	binary.LittleEndian.PutUint16(rsrc[0x3E:], 1)
	binary.LittleEndian.PutUint32(rsrc[0x40:], langEnglishUS)
	binary.LittleEndian.PutUint32(rsrc[0x44:], dataEntryAt)

	// IMAGE_RESOURCE_DATA_ENTRY (OffsetToData is relocated by ADDR32NB reloc).
	binary.LittleEndian.PutUint32(rsrc[0x48:], payloadAt)
	binary.LittleEndian.PutUint32(rsrc[0x4C:], uint32(len(manifest)))
	copy(rsrc[payloadAt:], manifest)

	ptrRaw := uint32(headerSize + secHdrSize)
	ptrReloc := ptrRaw + uint32(len(rsrc))
	ptrSym := ptrReloc + relocSize

	var out bytes.Buffer
	writeU16 := func(v uint16) { _ = binary.Write(&out, binary.LittleEndian, v) }
	writeU32 := func(v uint32) { _ = binary.Write(&out, binary.LittleEndian, v) }

	// COFF File Header (20 bytes).
	writeU16(machine)
	writeU16(1) // NumberOfSections
	writeU32(0) // TimeDateStamp (deterministic)
	writeU32(ptrSym)
	writeU32(1) // NumberOfSymbols
	writeU16(0) // SizeOfOptionalHeader
	writeU16(0) // Characteristics

	// Section Header ".rsrc" (40 bytes).
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	writeU32(0) // VirtualSize
	writeU32(0) // VirtualAddress
	writeU32(uint32(len(rsrc)))
	writeU32(ptrRaw)
	writeU32(ptrReloc)
	writeU32(0) // PointerToLinenumbers
	writeU16(1) // NumberOfRelocations
	writeU16(0) // NumberOfLinenumbers
	writeU32(imageScnCntInitializedData | imageScnMemRead)

	// Section Raw Data.
	out.Write(rsrc)

	// Relocation (10 bytes): relocate OffsetToData at 0x48 relative to section symbol 0.
	writeU32(dataEntryAt)
	writeU32(0)
	writeU16(relocType)

	// Symbol Table Entry 0: ".rsrc" static section symbol (18 bytes).
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	writeU32(0) // Value
	writeU16(1) // SectionNumber (1-based)
	writeU16(0) // Type
	out.WriteByte(imageSymClassStatic)
	out.WriteByte(0) // NumberOfAuxSymbols

	// String Table (4 bytes length, empty).
	writeU32(4)

	return out.Bytes()
}
