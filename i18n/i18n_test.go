package i18n

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"text/template"

	"leblanc.io/open-go-base/appconf"
)

const enYAML = `
hello: Hello
greeting: Hello {{.Name}}

cats:
  one: "{{.Count}} cat"
  other: "{{.Count}} cats"
`

const frYAML = `
hello: Bonjour
greeting: Bonjour {{.Name}}

cats:
  one: "{{.Count}} chat"
  other: "{{.Count}} chats"
`

func newBundle(t *testing.T) *Bundle {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "en.yaml"), []byte(enYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fr.yaml"), []byte(frYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := New(appconf.I18n{Dir: dir, DefaultLanguage: "en"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

// newBundleFS construit un Bundle depuis un fs.FS en mémoire (comme le ferait un
// embed.FS), les locales rangées dans un sous-dossier "locales".
func newBundleFS(t *testing.T) *Bundle {
	t.Helper()
	fsys := fstest.MapFS{
		"locales/en.yaml": {Data: []byte(enYAML)},
		"locales/fr.yaml": {Data: []byte(frYAML)},
		"locales/README":  {Data: []byte("ignoré : pas une locale")},
	}
	b, err := NewFS(fsys, "locales", "en")
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	return b
}

func TestNewFS(t *testing.T) {
	b := newBundleFS(t)

	// Langues déduites des fichiers embarqués.
	got := map[string]bool{}
	for _, tag := range b.Languages() {
		got[tag.String()] = true
	}
	if !got["en"] || !got["fr"] {
		t.Errorf("langues attendues en+fr, obtenu %v", b.Languages())
	}

	// Forçage, données de template, pluriel et repli fonctionnent comme via New.
	if s := b.Localizer("fr", "").T("hello"); s != "Bonjour" {
		t.Errorf("T(hello) = %q, want Bonjour", s)
	}
	if s := b.Localizer("fr", "").T("greeting", map[string]any{"Name": "Sam"}); s != "Bonjour Sam" {
		t.Errorf("T(greeting) = %q, want 'Bonjour Sam'", s)
	}
	if s := b.Localizer("", "en").Tn("cats", 3); s != "3 cats" {
		t.Errorf("Tn(cats,3) = %q, want '3 cats'", s)
	}
}

func TestNewFS_NoFiles(t *testing.T) {
	fsys := fstest.MapFS{"locales/README": {Data: []byte("pas de YAML ici")}}
	if _, err := NewFS(fsys, "locales", "en"); err == nil {
		t.Error("attendu une erreur quand aucun fichier de traduction n'est présent")
	}
}

func TestNewFS_MissingDir(t *testing.T) {
	if _, err := NewFS(fstest.MapFS{}, "absent", "en"); err == nil {
		t.Error("attendu une erreur pour un dossier inexistant")
	}
}

func TestNew_NoFiles(t *testing.T) {
	if _, err := New(appconf.I18n{Dir: t.TempDir(), DefaultLanguage: "en"}); err == nil {
		t.Error("attendu une erreur quand aucun fichier de traduction n'est présent")
	}
}

func TestNew_BadDefaultLanguage(t *testing.T) {
	if _, err := New(appconf.I18n{Dir: t.TempDir(), DefaultLanguage: "!!!"}); err == nil {
		t.Error("attendu une erreur pour une langue par défaut invalide")
	}
}

func TestLanguagesDiscoveredDynamically(t *testing.T) {
	b := newBundle(t)
	got := map[string]bool{}
	for _, tag := range b.Languages() {
		got[tag.String()] = true
	}
	if !got["en"] || !got["fr"] {
		t.Errorf("langues attendues en+fr, obtenu %v", b.Languages())
	}
}

func TestForceLanguageWins(t *testing.T) {
	b := newBundle(t)
	// Accept-Language dit "en" mais on force "fr".
	loc := b.Localizer("fr", "en-US,en;q=0.9")
	if got := loc.T("hello"); got != "Bonjour" {
		t.Errorf("T(hello) = %q, want Bonjour", got)
	}
	if loc.Lang().String() != "fr" {
		t.Errorf("Lang() = %q, want fr", loc.Lang())
	}
}

func TestAcceptLanguageDetection(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("", "fr-CH,fr;q=0.9,en;q=0.5")
	if got := loc.T("hello"); got != "Bonjour" {
		t.Errorf("T(hello) = %q, want Bonjour", got)
	}
}

// La langue par défaut ne doit pas l'emporter sur une préférence régionale du
// navigateur (en-GB servi en français quand le défaut est fr).
func TestAcceptLanguageBeatsDefault(t *testing.T) {
	b, err := NewFS(fstest.MapFS{
		"en.yaml": {Data: []byte(enYAML)},
		"fr.yaml": {Data: []byte(frYAML)},
	}, ".", "fr")
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	cases := []struct{ force, accept, hello, base string }{
		{"", "en-GB,en;q=0.9", "Hello", "en"},
		{"", "en-GB", "Hello", "en"},
		{"", "de,en-US;q=0.8", "Hello", "en"},
		{"", "fr-CH,en;q=0.5", "Bonjour", "fr"},
		{"", "de", "Bonjour", "fr"},
		{"", "", "Bonjour", "fr"},
		{"en-GB", "fr", "Hello", "en"},
		{"fr", "en-GB", "Bonjour", "fr"},
		// Langue forcée indisponible ou invalide : le navigateur décide.
		{"de", "en-GB", "Hello", "en"},
		{"!!!", "en-GB", "Hello", "en"},
	}
	for _, c := range cases {
		loc := b.Localizer(c.force, c.accept)
		if got := loc.T("hello"); got != c.hello {
			t.Errorf("Localizer(%q, %q): T(hello) = %q, want %q", c.force, c.accept, got, c.hello)
		}
		if base, _ := loc.Lang().Base(); base.String() != c.base {
			t.Errorf("Localizer(%q, %q): Lang() = %v, want %s", c.force, c.accept, loc.Lang(), c.base)
		}
	}
}

func TestFallbackToDefault(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("", "de-DE,de;q=0.9") // non disponible -> repli en
	if got := loc.T("hello"); got != "Hello" {
		t.Errorf("T(hello) = %q, want Hello (repli défaut)", got)
	}
	if loc.Lang().String() != "en" {
		t.Errorf("Lang() = %q, want en", loc.Lang())
	}
}

func TestTemplateData(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("fr", "")
	if got := loc.T("greeting", map[string]any{"Name": "Sam"}); got != "Bonjour Sam" {
		t.Errorf("T(greeting) = %q, want 'Bonjour Sam'", got)
	}
}

func TestPlural(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("", "en")
	if got := loc.Tn("cats", 1); got != "1 cat" {
		t.Errorf("Tn(cats,1) = %q, want '1 cat'", got)
	}
	if got := loc.Tn("cats", 3); got != "3 cats" {
		t.Errorf("Tn(cats,3) = %q, want '3 cats'", got)
	}
}

func TestMissingMessageReturnsID(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("en", "")
	if got := loc.T("does.not.exist"); got != "does.not.exist" {
		t.Errorf("T(absent) = %q, want l'id renvoyé tel quel", got)
	}
}

func TestFromRequest(t *testing.T) {
	b := newBundle(t)

	// Forçage via ?lang=fr
	r1 := httptest.NewRequest(http.MethodGet, "/?lang=fr", nil)
	r1.Header.Set("Accept-Language", "en")
	if got := b.FromRequest(r1).T("hello"); got != "Bonjour" {
		t.Errorf("?lang=fr: T(hello) = %q, want Bonjour", got)
	}

	// Sans forçage -> Accept-Language
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	r2.Header.Set("Accept-Language", "fr")
	if got := b.FromRequest(r2).T("hello"); got != "Bonjour" {
		t.Errorf("Accept-Language fr: T(hello) = %q, want Bonjour", got)
	}
}

func TestFuncMapInTemplate(t *testing.T) {
	b := newBundle(t)
	loc := b.Localizer("fr", "")

	tmpl := template.Must(template.New("t").Funcs(loc.FuncMap()).Parse(
		`{{ T "greeting" . }} | {{ Tn "cats" 2 }}`,
	))
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, map[string]any{"Name": "Sam"}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	want := "Bonjour Sam | 2 chats"
	if buf.String() != want {
		t.Errorf("template = %q, want %q", buf.String(), want)
	}
}
