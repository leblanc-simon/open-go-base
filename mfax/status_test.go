package mfax

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUnauthorizedWriter(t *testing.T) {
	cases := map[string]struct {
		render func(w http.ResponseWriter)
		want   int
	}{
		"rien écrit":       {func(http.ResponseWriter) {}, 401},
		"corps seul":       {func(w http.ResponseWriter) { _, _ = w.Write([]byte("x")) }, 401},
		"200 explicite":    {func(w http.ResponseWriter) { w.WriteHeader(200); _, _ = w.Write([]byte("x")) }, 401},
		"401 explicite":    {func(w http.ResponseWriter) { w.WriteHeader(401) }, 401},
		"erreur de rendu":  {func(w http.ResponseWriter) { w.WriteHeader(500) }, 500},
		"Flusher":          {func(w http.ResponseWriter) { w.(http.Flusher).Flush() }, 401},
		"ResponseControl.": {func(w http.ResponseWriter) { _ = http.NewResponseController(w).Flush() }, 401},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			w := &unauthorizedWriter{ResponseWriter: rec}
			w.Header().Set("Cache-Control", "no-store")
			c.render(w)
			w.commit()
			res := rec.Result()
			if res.StatusCode != c.want {
				t.Errorf("statut = %d, want %d", res.StatusCode, c.want)
			}
			if got := res.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
		})
	}
}
