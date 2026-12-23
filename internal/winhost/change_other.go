//go:build !windows

package winhost

import (
	"context"

	"github.com/kwl3434/scve/internal/patch"
)

// Local exists on other systems only so that the agent compiles.
type Local struct{}

func (Local) Build() (string, error)                  { return "", errNotWindows }
func (Local) Boot() (string, error)                   { return "", errNotWindows }
func (Local) Search(context.Context) (Updates, error) { return Updates{}, errNotWindows }
func (Local) Install(context.Context, Offer) error    { return errNotWindows }
func (Local) Remove(context.Context, string) error    { return errNotWindows }
func (Local) Restart(context.Context, string) error   { return errNotWindows }

type Services struct{ patch.Services }

func (Services) Active(context.Context, string) (bool, error) { return false, errNotWindows }
