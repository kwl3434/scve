package notify

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The log gets the reason of a failed notification. The address of a webhook
// is a password: whoever has it can post there.
func TestFailureNamesReasonWithoutWebhookAddress(t *testing.T) {
	const secret = "T000-B000-do-not-log-this"
	refusing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }))
	defer refusing.Close()
	gone := httptest.NewTLSServer(http.NotFoundHandler())
	gone.Close()
	untrusted := http.DefaultTransport
	http.DefaultTransport = refusing.Client().Transport
	defer func() { http.DefaultTransport = untrusted }()
	for want, base := range map[string]string{"answer: 404": refusing.URL, "connect: dial tcp": gone.URL} {
		err := Delivery{}.Send(context.Background(), Target{Kind: "slack", URL: base + "/services/" + secret, Lang: "en"}, Event{Kind: "test", Lang: "en"})
		if !errors.Is(err, failed) || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("the error has the webhook address: %v", err)
		}
	}
	err := mail(context.Background(), Target{Kind: "email", SMTP: strings.TrimPrefix(gone.URL, "https://"), Lang: "en"}, "", "")
	if err == nil || !strings.Contains(err.Error(), "connect: dial tcp") {
		t.Errorf("mail: %v", err)
	}
}
