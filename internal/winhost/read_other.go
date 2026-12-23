//go:build !windows

package winhost

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("this is not a Windows host")

func Shell() (string, error) { return "", errNotWindows }

func Search(context.Context) (Updates, error) { return Updates{}, errNotWindows }
