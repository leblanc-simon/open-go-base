package mfax

import "net/http"

// unauthorizedWriter répond 401 par défaut, mais seulement à la première
// écriture : le rendu garde la main sur les en-têtes. Un WriteHeader(200) du
// rendu donne aussi 401 (un rendu qui ignore l'échec ne doit pas l'annoncer
// comme un succès) ; tout autre statut est respecté.
type unauthorizedWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *unauthorizedWriter) WriteHeader(status int) {
	if status == http.StatusOK {
		status = http.StatusUnauthorized
	}
	// Une réponse 1xx est provisoire : le statut final reste à écrire.
	if status >= 200 {
		w.wrote = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *unauthorizedWriter) Write(p []byte) (int, error) {
	w.commit()
	return w.ResponseWriter.Write(p)
}

// Flush implémente http.Flusher : sans lui, vider le tampon enverrait 200.
func (w *unauthorizedWriter) Flush() {
	w.commit()
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap donne accès au ResponseWriter d'origine (http.ResponseController).
func (w *unauthorizedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// commit écrit le 401 si le rendu n'a pas encore écrit de statut.
func (w *unauthorizedWriter) commit() {
	if !w.wrote {
		w.WriteHeader(http.StatusUnauthorized)
	}
}
