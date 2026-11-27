//go:build !windows

package state

import "os"

func replaceFile(srcPath, dstPath string) error {
	return os.Rename(srcPath, dstPath)
}
