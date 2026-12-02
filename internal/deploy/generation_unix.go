//go:build darwin || linux

package deploy

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func generation(f *os.File) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d/%d/%d/%d", st.Dev, st.Ino, st.Ctim.Sec, st.Ctim.Nsec), nil
}
