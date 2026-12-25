package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/kwl3434/scve/internal/kube"
)

var (
	ErrKubeconfig = errors.New("invalid or unsafe kubeconfig")
	ErrWorkloads  = errors.New("cannot read Kubernetes workloads")
	// ErrImageSource is a source without a registry, or with a tag.
	ErrImageSource = errors.New("invalid image source")
)

// SetAllowDeploy changes the switch. On adds image sources to those allowed
// before, off forgets them all.
func SetAllowDeploy(path string, on bool, sources ...string) error {
	c, err := Load(path)
	if err != nil {
		return err
	}
	if on && c.Kubeconfig == "" {
		return ErrKubeconfig
	}
	var list []string
	if on {
		list = strings.Fields(c.ImageSources)
	}
	for _, s := range sources {
		source, ok := kube.ParseImageSource(s)
		if !ok {
			return ErrImageSource
		}
		if !slices.Contains(list, source) {
			list = append(list, source)
		}
	}
	c.AllowDeploy, c.ImageSources = on, strings.Join(list, " ")
	return Save(path, c)
}

// allowsImage limits what a manager in the wrong hands can start in the
// cluster. The engine changes nothing unless the workload really uses
// expected, so the manager cannot invent the repository in use.
func (c Config) allowsImage(image, expected string) bool {
	return image == "" || kube.Repository(image) == kube.Repository(expected) ||
		slices.ContainsFunc(strings.Fields(c.ImageSources), func(s string) bool { return kube.FromSource(image, s) })
}

func SetKubernetes(path, file, name string) error {
	_, err := ConfigureKubernetes(context.Background(), path, file, name)
	return err
}

// ConfigureKubernetes proves read access before saving either setting.
// Resolve the default context once so later changes cannot redirect a job.
func ConfigureKubernetes(ctx context.Context, path, file, name string) (int, error) {
	c, err := Load(path)
	if err != nil {
		return 0, err
	}
	if file == "" {
		if c.Kubeconfig != "" {
			// The agent may be stopped. Keep the notice until acknowledged.
			if err := writeJobFile(path+".kubernetes-off", []byte(c.enrollment())); err != nil {
				return 0, err
			}
		}
		c.Kubeconfig, c.KubeContext, c.AllowDeploy, c.ImageSources = "", "", false, ""
		return 0, Save(path, c)
	}
	file, err = checkKubeconfig(file)
	if err != nil {
		return 0, err
	}
	e := kube.Engine{Kubectl: gatewayKubectl(file, nil)}
	if name == "" {
		b, err := e.Kubectl(ctx, nil, "config", "current-context")
		name = strings.TrimSpace(string(b))
		if err != nil || name == "" {
			return 0, ErrWorkloads
		}
	}
	list, err := e.Workloads(ctx, name)
	if err != nil {
		return 0, ErrWorkloads
	}
	if c.Kubeconfig != file || c.KubeContext != name {
		c.AllowDeploy, c.ImageSources = false, ""
	}
	c.Kubeconfig, c.KubeContext = file, name
	return len(list), Save(path, c)
}

// A new token invalidates the permission to change the cluster, but the
// same manager can still receive the outcome of a previous deployment.
func (c Config) managerID() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(c.Server+"\x00"+c.ServerKey)))
}

func (c Config) enrollment() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(c.Server+"\x00"+c.ServerKey+"\x00"+c.Token)))
}

// kubectlAction names what was asked, such as "patch deployment", from our own
// arguments and never from an answer.
func kubectlAction(args []string) string {
	var words []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") && len(words) < 2 {
			words = append(words, a)
		}
	}
	return strings.Join(words, " ")
}

func gatewayKubectl(path string, fake kube.Kubectl) kube.Kubectl {
	return func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		run := fake
		file := path
		if run == nil {
			var err error
			file, err = checkKubeconfig(path)
			if err != nil || file != path {
				return nil, ErrKubeconfig
			}
			run = kube.Run
		}
		out, err := run(ctx, stdin, append([]string{"--kubeconfig=" + file}, args...)...)
		if err != nil {
			// Do not copy stderr, including output from credential plugins,
			// into the journal. Keep only distinctions the engine needs.
			switch text := err.Error(); {
			case strings.Contains(text, "Error from server (Forbidden)"):
				return nil, &kube.Problem{Key: kube.ReasonForbidden, Params: []string{kubectlAction(args)}}
			case strings.Contains(text, "You must be logged in to the server"):
				return nil, &kube.Problem{Key: kube.ReasonLogin}
			}
			detail := "kubectl failed"
			for _, s := range []string{"Error from server (NotFound)", "Error from server (Conflict)"} {
				if strings.Contains(err.Error(), s) {
					detail = s
					break
				}
			}
			return nil, &kube.Problem{Key: kube.ReasonKubectl, Params: []string{detail}}
		}
		return out, nil
	}
}
