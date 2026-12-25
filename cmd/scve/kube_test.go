package main

import (
	"strings"
	"testing"
)

func TestKubeMessages(t *testing.T) {
	for _, lang := range []string{"en", "ko", "ja", "zh-TW"} {
		o := options{lang: lang}
		for key, params := range map[string][]string{
			"kube.reason.rollout": {"web-1: ImagePullBackOff"}, "kube.reason.restarts": {"web-1/app", "2"}, "kube.reason.not-ready": nil,
			"kube.reason.paused": {"not used"}, "kube.note.helm": {"nginx@sha256:1"}, "kube.note.pinned": {"nginx@sha256:1"},
		} {
			text := o.kubeText(key, params)
			if strings.Contains(text, "%!") || text == key || key != "kube.reason.paused" && key != "kube.note.helm" && len(params) > 0 && !strings.Contains(text, params[0]) {
				t.Errorf("%s %s: %q", lang, key, text)
			}
		}
	}
}
