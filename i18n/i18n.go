package i18n

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	goi18n "github.com/nicksnyder/go-i18n/v2/i18n"
	"golang.org/x/text/language"
	"gopkg.in/yaml.v3"

	"leblanc.io/open-go-base/appconf"
)

// QueryParam est le nom du paramètre de requête utilisé par FromRequest pour
// forcer une langue (ex. /page?lang=fr).
const QueryParam = "lang"

// Bundle regroupe les traductions chargées et la logique de sélection de langue.
// Il est sûr en lecture concurrente ; à construire une fois au démarrage.
type Bundle struct {
	bundle      *goi18n.Bundle
	matcher     language.Matcher
	defaultLang language.Tag
	languages   []language.Tag
}

// New charge tous les fichiers de traduction YAML (.yaml, .yml) présents dans
// cfg.Dir sur le système de fichiers. La langue par défaut
// (cfg.DefaultLanguage) sert de repli. C'est un raccourci vers NewFS sur le
// disque ; pour embarquer les locales dans le binaire, voir NewFS.
func New(cfg appconf.I18n) (*Bundle, error) {
	return NewFS(os.DirFS(cfg.Dir), ".", cfg.DefaultLanguage)
}

// NewFS charge les traductions YAML (.yaml, .yml) depuis dir dans le système de
// fichiers fsys — typiquement un embed.FS pour livrer les locales dans le
// binaire. dir est le sous-dossier à lire ("." pour la racine de fsys).
// defaultLanguage (tag BCP 47, ex. "en") sert de repli.
//
//	//go:embed locales/*.yaml
//	var localesFS embed.FS
//	bundle, err := i18n.NewFS(localesFS, "locales", "en")
func NewFS(fsys fs.FS, dir, defaultLanguage string) (*Bundle, error) {
	def, err := language.Parse(defaultLanguage)
	if err != nil {
		return nil, fmt.Errorf("i18n: langue par défaut invalide %q: %w", defaultLanguage, err)
	}

	gb := goi18n.NewBundle(def)
	gb.RegisterUnmarshalFunc("yaml", yaml.Unmarshal)
	gb.RegisterUnmarshalFunc("yml", yaml.Unmarshal)

	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("i18n: lecture du dossier %q: %w", dir, err)
	}

	loaded := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(strings.TrimPrefix(filepath.Ext(e.Name()), ".")) {
		case "yaml", "yml":
			buf, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
			if err != nil {
				return nil, fmt.Errorf("i18n: lecture de %q: %w", e.Name(), err)
			}
			// ParseMessageFileBytes déduit la langue du nom de fichier
			// (fr.yaml -> fr) : lui passer le nom, pas un chemin complet.
			if _, err := gb.ParseMessageFileBytes(buf, e.Name()); err != nil {
				return nil, fmt.Errorf("i18n: chargement de %q: %w", e.Name(), err)
			}
			loaded++
		}
	}
	if loaded == 0 {
		return nil, fmt.Errorf("i18n: aucun fichier de traduction YAML dans %q", dir)
	}

	// La langue par défaut en tête : le matcher l'utilise comme repli quand
	// aucune préférence ne correspond.
	tags := dedupeTags(append([]language.Tag{def}, gb.LanguageTags()...))

	return &Bundle{
		bundle:      gb,
		matcher:     language.NewMatcher(tags),
		defaultLang: def,
		languages:   tags,
	}, nil
}

// Languages retourne les langues disponibles (la langue par défaut en premier).
func (b *Bundle) Languages() []language.Tag {
	return b.languages
}

// Localizer construit un localizer pour une requête. force (ex. "fr") l'emporte
// s'il est non vide et disponible ; sinon acceptLanguage (valeur brute de
// l'en-tête Accept-Language) est utilisé ; la langue par défaut ne sert que si
// aucune préférence ne correspond à une langue disponible.
func (b *Bundle) Localizer(force, acceptLanguage string) *Localizer {
	tag, idx := b.resolve(force, acceptLanguage)

	// Seule la langue résolue est transmise : placée parmi les préférences du
	// navigateur, la langue par défaut (correspondance exacte) l'emporterait
	// sur une préférence régionale (en-GB pour en).
	return &Localizer{
		loc:  goi18n.NewLocalizer(b.bundle, b.languages[idx].String()),
		lang: tag,
	}
}

// resolve choisit la langue disponible : force, puis acceptLanguage, puis la
// langue par défaut. Renvoie la langue et son indice dans b.languages.
func (b *Bundle) resolve(force, acceptLanguage string) (language.Tag, int) {
	for _, accept := range []string{force, acceptLanguage} {
		prefs, _, err := language.ParseAcceptLanguage(accept)
		if err != nil || len(prefs) == 0 {
			continue
		}
		if tag, idx, conf := b.matcher.Match(prefs...); conf != language.No {
			return tag, idx
		}
	}
	tag, idx, _ := b.matcher.Match()
	return tag, idx
}

// FromRequest construit un Localizer pour r : le paramètre de requête QueryParam
// (ex. ?lang=fr) force la langue, à défaut l'en-tête Accept-Language est utilisé.
func (b *Bundle) FromRequest(r *http.Request) *Localizer {
	return b.Localizer(r.URL.Query().Get(QueryParam), r.Header.Get("Accept-Language"))
}

// Localizer est lié à une langue résolue. À créer par requête.
type Localizer struct {
	loc  *goi18n.Localizer
	lang language.Tag
}

// Lang retourne la langue résolue (tag BCP 47).
func (l *Localizer) Lang() language.Tag {
	return l.lang
}

// T traduit messageID. Une donnée de template optionnelle peut être fournie
// (ex. map[string]any{"Name": "Sam"} pour un message "Hello {{.Name}}"). Si la
// traduction est absente, messageID est renvoyé tel quel (repli visible et non
// fatal).
func (l *Localizer) T(messageID string, data ...any) string {
	cfg := &goi18n.LocalizeConfig{MessageID: messageID}
	if len(data) > 0 {
		cfg.TemplateData = data[0]
	}
	s, err := l.loc.Localize(cfg)
	if err != nil {
		return messageID
	}
	return s
}

// Tn traduit messageID en choisissant la forme plurielle selon count.
func (l *Localizer) Tn(messageID string, count int, data ...any) string {
	cfg := &goi18n.LocalizeConfig{MessageID: messageID, PluralCount: count}
	if len(data) > 0 {
		cfg.TemplateData = data[0]
	} else {
		cfg.TemplateData = map[string]any{"Count": count}
	}
	s, err := l.loc.Localize(cfg)
	if err != nil {
		return messageID
	}
	return s
}

// FuncMap expose T et Tn pour les templates Go. Le type de retour
// (map[string]any) est assignable aussi bien à text/template.FuncMap qu'à
// html/template.FuncMap.
//
//	tmpl.Funcs(loc.FuncMap())       // {{ T "greeting" . }}  {{ Tn "cats" 2 }}
func (l *Localizer) FuncMap() map[string]any {
	return map[string]any{
		"T":  l.T,
		"Tn": l.Tn,
	}
}

func dedupeTags(in []language.Tag) []language.Tag {
	seen := make(map[language.Tag]struct{}, len(in))
	out := make([]language.Tag, 0, len(in))
	for _, t := range in {
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
