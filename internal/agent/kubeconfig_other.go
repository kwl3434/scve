//go:build !linux

package agent

func checkKubeconfig(string) (string, error) { return "", ErrKubeconfig }
