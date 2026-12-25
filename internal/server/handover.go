package server

import (
	"encoding/json"
	"io"
	"os"
	"time"
)

// Sign-ins live only in memory. During an upgrade they pass to the new
// version through an unnamed file, so nobody has to sign in again.
type savedSession struct {
	UID     int64     `json:"uid"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
	// See accountState. Earlier versions did not save it.
	Account string `json:"account,omitempty"`
}

// SaveSessions writes the sign-ins to a file without a name (mode 0600,
// removed at once). Call it when no request runs any more.
func (s *Server) SaveSessions() (*os.File, error) {
	f, err := os.CreateTemp(s.DataDir, ".sessions-*")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	out := map[string]savedSession{}
	for k, v := range s.sessions {
		out[k] = savedSession{v.uid, v.csrf, v.expires, v.account}
	}
	if err := json.NewEncoder(f).Encode(out); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// LoadSessions takes over the sign-ins of the previous version. Call it
// before serving. On an error people sign in again.
func (s *Server) LoadSessions(f *os.File) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	in := map[string]savedSession{}
	if err := json.NewDecoder(f).Decode(&in); err != nil {
		return err
	}
	for k, v := range in {
		s.sessions[k] = session{uid: v.UID, csrf: v.CSRF, expires: v.Expires, account: v.Account}
	}
	return nil
}
