package agent

import (
	"os"
	"path/filepath"
	"syscall"
)

// kubeconfig may run a credential plugin as root. Use the checked target,
// and do not let another account replace it or one of its directories.
func checkKubeconfig(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrKubeconfig
	}
	file, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", ErrKubeconfig
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm()&0026 != 0 {
		return "", ErrKubeconfig
	}
	parent := filepath.Dir(file)
	for dir := parent; ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 {
			return "", ErrKubeconfig
		}
		// In a sticky ancestor such as /tmp only root can replace the
		// root-owned directory below it. The direct parent must be private
		// to writers even there.
		if st.Mode().Perm()&0022 != 0 && (dir == parent || st.Mode()&os.ModeSticky == 0) {
			return "", ErrKubeconfig
		}
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return file, nil
}
