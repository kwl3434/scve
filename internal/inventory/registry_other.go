//go:build !windows

package inventory

import "errors"

var errNotWindows = errors.New("this is not a Windows host")

func ReadWindows() (Windows, error) { return Windows{}, errNotWindows }

func WindowsID() (string, error) { return "", errNotWindows }
