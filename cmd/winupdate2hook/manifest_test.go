package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
)

func TestWindowsManifestAndSYSOObjects(t *testing.T) {
	manifest, err := os.ReadFile("winupdate2hook.exe.manifest")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	manifest = bytes.ReplaceAll(manifest, []byte("\r\n"), []byte("\n"))
	if !bytes.Contains(manifest, []byte(`level="asInvoker"`)) {
		t.Fatalf("manifest missing asInvoker requestedExecutionLevel")
	}

	targets := []struct {
		file      string
		machine   uint16
		relocType uint16
	}{
		{"rsrc_windows_amd64.syso", 0x8664, 0x0003},
		{"rsrc_windows_arm64.syso", 0xAA64, 0x0002},
	}

	for _, tc := range targets {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(tc.file)
			if err != nil {
				t.Fatalf("read %s: %v", tc.file, err)
			}
			if len(raw) < 60+0x58+len(manifest)+10+18+4 {
				t.Fatalf("%s too small (%d bytes)", tc.file, len(raw))
			}

			gotMachine := binary.LittleEndian.Uint16(raw[0:2])
			if gotMachine != tc.machine {
				t.Fatalf("COFF Machine = 0x%04X, want 0x%04X", gotMachine, tc.machine)
			}
			numSections := binary.LittleEndian.Uint16(raw[2:4])
			if numSections != 1 {
				t.Fatalf("NumberOfSections = %d, want 1", numSections)
			}
			secName := string(bytes.TrimRight(raw[20:28], "\x00"))
			if secName != ".rsrc" {
				t.Fatalf("SectionName = %q, want .rsrc", secName)
			}

			sizeOfRaw := binary.LittleEndian.Uint32(raw[36:40])
			ptrRaw := binary.LittleEndian.Uint32(raw[40:44])
			ptrReloc := binary.LittleEndian.Uint32(raw[44:48])
			numRelocs := binary.LittleEndian.Uint16(raw[52:54])
			if numRelocs != 1 {
				t.Fatalf("NumberOfRelocations = %d, want 1", numRelocs)
			}
			if ptrRaw != 60 || ptrReloc != ptrRaw+sizeOfRaw {
				t.Fatalf("unexpected offsets: ptrRaw=%d sizeOfRaw=%d ptrReloc=%d", ptrRaw, sizeOfRaw, ptrReloc)
			}

			relocVirtAddr := binary.LittleEndian.Uint32(raw[ptrReloc : ptrReloc+4])
			gotRelocType := binary.LittleEndian.Uint16(raw[ptrReloc+8 : ptrReloc+10])
			if relocVirtAddr != 0x48 || gotRelocType != tc.relocType {
				t.Fatalf("relocation = (va=0x%X, type=0x%04X), want (0x48, 0x%04X)", relocVirtAddr, gotRelocType, tc.relocType)
			}

			rsrc := raw[ptrRaw : ptrRaw+sizeOfRaw]
			if resType := binary.LittleEndian.Uint32(rsrc[0x10:0x14]); resType != 24 {
				t.Fatalf("resource type = %d, want 24 (RT_MANIFEST)", resType)
			}
			if resID := binary.LittleEndian.Uint32(rsrc[0x28:0x2C]); resID != 1 {
				t.Fatalf("resource ID = %d, want 1", resID)
			}
			dataOffset := binary.LittleEndian.Uint32(rsrc[0x48:0x4C])
			dataSize := binary.LittleEndian.Uint32(rsrc[0x4C:0x50])
			if dataOffset != 0x58 || int(dataSize) != len(manifest) {
				t.Fatalf("resource data entry = (offset=0x%X, size=%d), want (0x58, %d)", dataOffset, dataSize, len(manifest))
			}
			embedded := rsrc[dataOffset : dataOffset+dataSize]
			if !bytes.Equal(embedded, manifest) {
				t.Fatalf("embedded manifest bytes in %s do not match winupdate2hook.exe.manifest", tc.file)
			}
		})
	}
}
