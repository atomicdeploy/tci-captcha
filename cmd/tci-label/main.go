package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/atomicdeploy/tci-captcha"
	"github.com/atomicdeploy/tci-captcha/captcha"
	"github.com/atomicdeploy/tci-captcha/dataset"
)

var imageName = regexp.MustCompile(`^[a-f0-9]{64}\.(?:jpg|png)$`)

type imageItem struct {
	Site     tci.Site `json:"site"`
	SHA256   string   `json:"sha256"`
	File     string   `json:"file"`
	Label    string   `json:"label,omitempty"`
	ImageURL string   `json:"image_url"`
}

type server struct {
	store *dataset.Store
	csrf  string
	tmpl  *template.Template
}

type profileOverrides struct {
	charset, casePolicy        string
	minLength, maxLength       int
	charsetSet, casePolicySet  bool
	minLengthSet, maxLengthSet bool
}

func (overrides profileOverrides) requested() bool {
	return overrides.charsetSet || overrides.casePolicySet || overrides.minLengthSet || overrides.maxLengthSet
}

func (overrides profileOverrides) profile(site tci.Site) (captcha.Profile, error) {
	var profile captcha.Profile
	switch site {
	case tci.SiteInternet:
		profile = captcha.LegacyProfile()
	case tci.SiteFTTH:
		profile = captcha.FTTHProfile()
	default:
		return captcha.Profile{}, fmt.Errorf("unsupported training site %q", site)
	}
	if overrides.charsetSet {
		profile.Charset = overrides.charset
	}
	if overrides.casePolicySet {
		profile.CasePolicy = captcha.CasePolicy(overrides.casePolicy)
	}
	if overrides.minLengthSet {
		profile.MinLength = overrides.minLength
	}
	if overrides.maxLengthSet {
		profile.MaxLength = overrides.maxLength
	}
	if err := profile.Validate(); err != nil {
		return captcha.Profile{}, fmt.Errorf("invalid training profile override: %w", err)
	}
	return profile, nil
}

func validateProfileOverrideMode(exportModel string, overrides profileOverrides) error {
	if exportModel == "" && overrides.requested() {
		return fmt.Errorf("profile overrides require --export-model")
	}
	return nil
}

func main() {
	var root, listen, exportModel, evaluationReport, trainSite, modelID, splitSeed, profileCharset, profileCasePolicy string
	var featureWidth, featureHeight, holdoutPercent, minimumHoldoutImages, profileMinLength, profileMaxLength int
	var minimumExact, minimumCharacter, maximumAbstention float64
	flag.StringVar(&root, "dataset", "private-captcha-data", "private dataset directory")
	flag.StringVar(&listen, "listen", "127.0.0.1:8765", "loopback address")
	flag.StringVar(&exportModel, "export-model", "", "train, holdout-evaluate, and create this model JSON instead of serving the UI")
	flag.StringVar(&evaluationReport, "evaluation-report", "", "holdout report path (defaults to <export-model>.evaluation.json)")
	flag.StringVar(&trainSite, "train-site", string(tci.SiteInternet), "site to train: internet or myftth")
	flag.StringVar(&modelID, "model-id", "", "portable model identifier")
	flag.IntVar(&featureWidth, "feature-width", 24, "trained glyph feature width")
	flag.IntVar(&featureHeight, "feature-height", 32, "trained glyph feature height")
	flag.IntVar(&holdoutPercent, "holdout-percent", 20, "stable digest buckets reserved for independent evaluation")
	flag.IntVar(&minimumHoldoutImages, "min-holdout-images", 200, "minimum evaluated images; may only tighten the production floor of 200")
	flag.StringVar(&splitSeed, "split-seed", "tci-captcha-holdout-v1", "stable train/holdout split seed")
	flag.Float64Var(&minimumExact, "min-exact-accuracy", 0.995, "minimum exact accuracy; may only tighten the production floor of 0.995")
	flag.Float64Var(&minimumCharacter, "min-character-accuracy", 0.999, "minimum character accuracy; may only tighten the production floor of 0.999")
	flag.Float64Var(&maximumAbstention, "max-abstention-rate", 0, "maximum abstention rate; production export requires zero")
	flag.StringVar(&profileCharset, "profile-charset", "", "export-only canonical CAPTCHA charset override")
	flag.StringVar(&profileCasePolicy, "profile-case-policy", "", "export-only case policy override: exact or ascii-lower")
	flag.IntVar(&profileMinLength, "profile-min-length", 0, "export-only minimum answer length override")
	flag.IntVar(&profileMaxLength, "profile-max-length", 0, "export-only maximum answer length override")
	flag.Parse()
	setFlags := make(map[string]bool)
	flag.Visit(func(value *flag.Flag) { setFlags[value.Name] = true })
	overrides := profileOverrides{
		charset: profileCharset, casePolicy: profileCasePolicy, minLength: profileMinLength, maxLength: profileMaxLength,
		charsetSet: setFlags["profile-charset"], casePolicySet: setFlags["profile-case-policy"],
		minLengthSet: setFlags["profile-min-length"], maxLengthSet: setFlags["profile-max-length"],
	}
	if err := validateProfileOverrideMode(exportModel, overrides); err != nil {
		log.Fatal(err)
	}
	holdoutOptions := dataset.HoldoutOptions{
		HoldoutPercent: holdoutPercent, SplitSeed: splitSeed, MinimumHoldoutImages: minimumHoldoutImages,
		MinimumExactStringAccuracy: minimumExact, MinimumCharacterAccuracy: minimumCharacter,
		MaximumAbstentionRate: maximumAbstention,
	}
	if exportModel != "" {
		if err := validateProductionHoldoutOptions(holdoutOptions); err != nil {
			log.Fatal(err)
		}
	}
	store, err := dataset.New(root)
	if err != nil {
		log.Fatal(err)
	}
	if exportModel != "" {
		site := tci.Site(trainSite)
		profile, err := overrides.profile(site)
		if err != nil {
			log.Fatal(err)
		}
		model, report, evaluation, err := store.TrainAndEvaluate(context.Background(), site, dataset.TrainOptions{
			Profile: profile, ModelID: modelID, FeatureWidth: featureWidth, FeatureHeight: featureHeight,
		}, holdoutOptions)
		if err != nil {
			log.Fatal(err)
		}
		if evaluationReport == "" {
			evaluationReport = exportModel + ".evaluation.json"
		}
		if err := dataset.ExportValidatedBundle(exportModel, evaluationReport, model, evaluation); err != nil {
			log.Fatal(err)
		}
		metrics := evaluation.Profiles[model.Profile.Name]
		log.Printf("created %s model %q from %d training images and %d templates; %d held out: exact %.4f, character %.4f, abstention %.4f; report %s",
			site, model.ID, report.Images, report.Templates, metrics.Images, metrics.ExactStringAccuracy,
			metrics.CharacterAccuracy, metrics.AbstentionRate, evaluationReport)
		return
	}
	if evaluationReport != "" {
		log.Fatal("--evaluation-report requires --export-model")
	}
	if !isLoopbackListen(listen) {
		log.Fatal("refusing non-loopback --listen address")
	}
	token, err := randomToken()
	if err != nil {
		log.Fatal(err)
	}
	s := &server{store: store, csrf: token, tmpl: template.Must(template.New("index").Parse(indexHTML))}
	log.Printf("TCI labeler: http://%s/", listen)
	log.Fatal((&http.Server{
		Addr:              listen,
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}).ListenAndServe())
}

func validateProductionHoldoutOptions(options dataset.HoldoutOptions) error {
	if options.MinimumHoldoutImages < dataset.ProductionMinimumHoldoutImages ||
		!(options.MinimumExactStringAccuracy >= dataset.ProductionMinimumExactStringAccuracy && options.MinimumExactStringAccuracy <= 1) ||
		!(options.MinimumCharacterAccuracy >= dataset.ProductionMinimumCharacterAccuracy && options.MinimumCharacterAccuracy <= 1) ||
		options.MaximumAbstentionRate != dataset.ProductionMaximumAbstentionRate {
		return fmt.Errorf("export promotion gates must be at least %d holdout images, %.3f exact accuracy, %.3f character accuracy, and zero abstentions",
			dataset.ProductionMinimumHoldoutImages, dataset.ProductionMinimumExactStringAccuracy,
			dataset.ProductionMinimumCharacterAccuracy)
	}
	return nil
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /api/images", s.images)
	mux.HandleFunc("POST /api/labels", s.label)
	mux.HandleFunc("GET /image/{site}/{file}", s.image)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if !isLoopbackRequestHost(r.Host) {
			http.Error(w, "invalid host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost && !isLoopbackOrigin(r.Header.Get("Origin")) {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *server) index(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.Execute(w, map[string]string{"CSRF": s.csrf}); err != nil {
		log.Printf("render labeler: %v", err)
	}
}

func (s *server) images(w http.ResponseWriter, _ *http.Request) {
	items, err := s.listImages()
	if err != nil {
		http.Error(w, "could not list dataset", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *server) image(w http.ResponseWriter, r *http.Request) {
	site := tci.Site(r.PathValue("site"))
	file := r.PathValue("file")
	if (site != tci.SiteInternet && site != tci.SiteFTTH) || !imageName.MatchString(file) {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.store.Root(), "images", string(site), file)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, path)
}

func (s *server) label(w http.ResponseWriter, r *http.Request) {
	provided := r.Header.Get("X-CSRF-Token")
	if subtle.ConstantTimeCompare([]byte(provided), []byte(s.csrf)) != 1 {
		http.Error(w, "invalid request token", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	defer r.Body.Close()
	var in struct {
		Site   tci.Site `json:"site"`
		SHA256 string   `json:"sha256"`
		File   string   `json:"file"`
		Label  string   `json:"label"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if in.Site != tci.SiteInternet && in.Site != tci.SiteFTTH {
		http.Error(w, "invalid site", http.StatusBadRequest)
		return
	}
	base := filepath.Base(filepath.FromSlash(in.File))
	if !imageName.MatchString(base) || !strings.HasPrefix(base, in.SHA256+".") {
		http.Error(w, "invalid image reference", http.StatusBadRequest)
		return
	}
	path := filepath.Join(s.store.Root(), "images", string(in.Site), base)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		http.Error(w, "image not found", http.StatusNotFound)
		return
	}
	rec, err := s.store.Label(dataset.Image{
		SHA256:     in.SHA256,
		File:       filepath.ToSlash(filepath.Join("images", string(in.Site), base)),
		Site:       in.Site,
		CapturedAt: info.ModTime().UTC(),
	}, in.Label, "human", time.Now().UTC())
	if err != nil {
		http.Error(w, "invalid label", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusCreated, rec)
}

func (s *server) listImages() ([]imageItem, error) {
	records, err := s.store.Records()
	if err != nil {
		return nil, err
	}
	labels := make(map[string]string, len(records))
	for _, rec := range records {
		labels[string(rec.Site)+":"+rec.ImageSHA256] = rec.LabelASCII
	}
	var out []imageItem
	for _, site := range []tci.Site{tci.SiteInternet, tci.SiteFTTH} {
		entries, err := os.ReadDir(filepath.Join(s.store.Root(), "images", string(site)))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !imageName.MatchString(entry.Name()) {
				continue
			}
			sha := strings.SplitN(entry.Name(), ".", 2)[0]
			rel := filepath.ToSlash(filepath.Join("images", string(site), entry.Name()))
			out = append(out, imageItem{
				Site: site, SHA256: sha, File: rel, Label: labels[string(site)+":"+sha],
				ImageURL: "/image/" + string(site) + "/" + entry.Name(),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Label == "" && out[j].Label != "" {
			return true
		}
		if out[i].Label != "" && out[j].Label == "" {
			return false
		}
		return out[i].SHA256 < out[j].SHA256
	})
	return out, nil
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func isLoopbackListen(value string) bool {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func isLoopbackRequestHost(value string) bool {
	host := value
	if splitHost, _, err := net.SplitHostPort(value); err == nil {
		host = splitHost
	} else if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	}
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
}

func isLoopbackOrigin(value string) bool {
	if value == "" {
		return true
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "http" && parsed.User == nil && parsed.Path == "" &&
		parsed.RawQuery == "" && parsed.Fragment == "" && isLoopbackRequestHost(parsed.Host)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

const indexHTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>TCI CAPTCHA labeler</title><style>
body{font:16px system-ui,sans-serif;max-width:980px;margin:2rem auto;padding:0 1rem;color:#172033;background:#f5f7fb}
.card{background:#fff;border:1px solid #d9dfeb;border-radius:12px;padding:1.25rem;box-shadow:0 8px 30px #17203312}
img{display:block;max-width:100%;min-width:70%;height:auto;margin:1rem auto;background:#fff;border:1px solid #ccd4e0;image-rendering:auto}
.row{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap} input,button{font:inherit;padding:.7rem .9rem;border-radius:8px;border:1px solid #aeb8ca}
input{flex:1;min-width:14rem;font-size:1.4rem;letter-spacing:.15em}button{background:#1357c5;color:#fff;border-color:#1357c5;cursor:pointer}button[disabled]{opacity:.45}
.meta{color:#667085;font-family:ui-monospace,monospace;font-size:.82rem;overflow-wrap:anywhere}.ok{color:#08783f}.err{color:#b42318}
</style></head><body><h1>TCI CAPTCHA labeler</h1><p>Labels stay on this computer. Enter the complete visible code; no credentials or cookies are stored.</p>
<main class="card"><div id="empty" hidden>No images found under <code>dataset/images/{internet,myftth}</code>.</div><section id="work" hidden>
<div class="row"><strong id="site"></strong><span id="count"></span><span id="status"></span></div><img id="captcha" alt="CAPTCHA to label">
<div class="meta" id="sha"></div><form id="form" class="row"><input id="label" autocomplete="off" required autofocus aria-label="Full CAPTCHA label"><button>Save and next</button><button type="button" id="skip">Skip</button></form>
</section></main><script>
'use strict';const csrf={{printf "%q" .CSRF}};let items=[],index=0;
const q=s=>document.querySelector(s);const work=q('#work'),empty=q('#empty'),status=q('#status');
function show(){if(!items.length){empty.hidden=false;work.hidden=true;return}work.hidden=false;empty.hidden=true;const x=items[index%items.length];q('#site').textContent=x.site;q('#count').textContent=(index%items.length+1)+' / '+items.length;q('#sha').textContent=x.sha256;q('#captcha').src=x.image_url;q('#label').value=x.label||'';q('#label').focus();status.textContent='';}
async function load(){const r=await fetch('/api/images');items=await r.json();show()}
q('#form').addEventListener('submit',async e=>{e.preventDefault();const x=items[index%items.length];const value=q('#label').value;const r=await fetch('/api/labels',{method:'POST',headers:{'content-type':'application/json','x-csrf-token':csrf},body:JSON.stringify({site:x.site,sha256:x.sha256,file:x.file,label:value})});if(!r.ok){status.className='err';status.textContent=await r.text();return}x.label=value;status.className='ok';index=(index+1)%items.length;show()});
q('#skip').addEventListener('click',()=>{index=(index+1)%items.length;show()});load().catch(e=>{status.className='err';status.textContent=e.message});
</script></body></html>`
