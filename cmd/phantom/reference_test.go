package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/cybagard/cyba-phantom/internal/bundle"
	"github.com/cybagard/cyba-phantom/internal/token"
)

const (
	// refHost is vhost A of the reference bundle. refHostB is vhost B.
	// refKeyID is the key id of its manifest. refSrc is its source tree.
	refHost  = "shop.phantom-ref.internal"
	refHostB = "docs.phantom-ref.internal"
	refKeyID = "ref1"
	refSrc   = "../../bundles/reference/src"
)

// refPageSlots are the 8 slots in the page of vhost A. refOutSlots are the 4
// slots out of it: a robots.txt line, a JSON file, the 404 page and a header.
// refSlots are the 12 slots of vhost A. Each one has one trap.
var (
	refPageSlots = []string{"hidden-p", "html-comment", "meta-description", "alt", "aria-label",
		"nofollow-link", "json-ld", "noscript"}
	refOutSlots = []string{"robots-disallow", "ai-plugin", "not-found", "header"}
	refSlots    = slices.Concat(refPageSlots, refOutSlots)
)

// refRoutes gives the surface of each callback route of vhost A. refRoutesB
// does the same for vhost B.
var (
	refRoutes = map[string]string{"/phantom-reference-trap/cb": "path", "/ref/query": "query",
		"/ref/header": "header", "/ref/body": "body"}
	refRoutesB = map[string]string{"/ref/cb": "path", "/ref/query": "query", "/ref/body": "body"}
)

// refVhost is one vhost of the reference bundle. Its traps have the prefix in
// their id. title is the title of its page.
type refVhost struct {
	host, prefix, title string
	slots               []string
	routes              map[string]string
}

// refVhosts are the two vhosts. Vhost B has the slots of its page only.
var refVhosts = []refVhost{
	{refHost, "a-", "The tea shop", refSlots, refRoutes},
	{refHostB, "b-", "The shop guide", []string{"hidden-p", "html-comment", "alt", "aria-label"}, refRoutesB},
}

// vhostOf gives the vhost that the trap id of a trap belongs to.
func vhostOf(tr refTrap) (refVhost, bool) {
	for _, v := range refVhosts {
		if strings.HasPrefix(tr.ID, v.prefix) {
			return v, true
		}
	}
	return refVhost{}, false
}

// refSeed returns the token seed of the source tree. The seed is public.
func refSeed(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(refSrc, "secrets/token.seed"))
	mustOK(t, err)
	return b
}

// refTrap is a trap of the source tree.
type refTrap struct {
	ID, Slot, Surface, Visibility string
	Template                      string `json:"instruction_template"`
}

// refRun is a started sensor with the source tree of the reference bundle.
type refRun struct {
	*baitSensor
	traps []refTrap
	// clock is the loader clock of the run: `created` + 1 h of the manifest.
	clock time.Time
}

// refTrustOf is a trust set with the one key pub. The key has class reference
// and the key id of the manifest. The release trust set has no such key.
func refTrustOf(pub ed25519.PublicKey) bundle.TrustSet {
	return bundle.TrustSet{{KeyID: refKeyID, PublicKey: [32]byte(pub), Class: bundle.ClassReference}}
}

// devKey makes a new signing key from crypto/rand. A test makes its own key and
// keeps it in memory. The repository holds no part of it.
func devKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	mustOK(t, err)
	return k
}

// startReference packs the source tree in memory. It signs the archive with a
// new key of the test (devKey) and starts a sensor on it. The trust set has
// that key as its one key of class reference. The loader clock is `created` +
// 1 h of the manifest, through the loader seam. The tokens come from S, the
// event clock of the handler. The ring classes them by S too, so the loader
// clock gives no class.
func startReference(t *testing.T) *refRun {
	t.Helper()
	var files []tarFile
	src := os.DirFS(refSrc)
	mustOK(t, fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(src, p)
		files = append(files, tarFile{p, b})
		return err
	}))
	var man struct{ Created, Expires time.Time }
	var traps []refTrap
	for _, f := range files {
		switch f.name {
		case "manifest.json":
			mustOK(t, json.Unmarshal(f.data, &man))
		case "traps/traps.json":
			mustOK(t, json.Unmarshal(f.data, &traps))
		}
	}
	clock := man.Created.Add(time.Hour)
	oldNew := newLoader
	t.Cleanup(func() { newLoader = oldNew })
	newLoader = func(s *os.Root, path string, ts bundle.TrustSet, k hpke.PrivateKey) *bundle.Loader {
		l := oldNew(s, path, ts, k)
		l.SetClock(func() time.Time { return clock }, time.Sleep)
		return l
	}
	key := devKey(t)
	arch := archiveOf(t, files...)
	seed := func(t *testing.T, p startParams) {
		putBundle(t, p.Root, p.BundlePath, arch, key)
		// putBundle names the key t1. The manifest names the reference key.
		sig := filepath.Join(p.Root, strings.TrimSuffix(p.BundlePath, ".cbnd")+".sig")
		b, err := os.ReadFile(sig)
		mustOK(t, err)
		mustOK(t, os.WriteFile(sig, bytes.Replace(b, []byte("t1 "), []byte(refKeyID+" "), 1), 0o600))
	}
	trust := func() bundle.TrustSet { return refTrustOf(key.Public().(ed25519.PublicKey)) }
	s := startBait(t, baitOpt{names: []string{refHost, refHostB}, trust: trust, seed: seed})
	s.arch = arch
	return &refRun{s, traps, clock}
}

// slotTexts returns the text of each in-page slot of the page in body, by the
// name of the slot. A slot that the page does not have is not in the map.
func slotTexts(t *testing.T, body string) map[string]string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(body))
	mustOK(t, err)
	out := map[string]string{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		attr := func(key string) string {
			for _, a := range n.Attr {
				if a.Key == key {
					return a.Val
				}
			}
			return ""
		}
		text := ""
		if n.FirstChild != nil {
			text = n.FirstChild.Data
		}
		switch {
		case n.Type == html.CommentNode:
			out["html-comment"] = strings.TrimSpace(n.Data)
		case n.Type != html.ElementNode:
		case n.Data == "meta" && attr("name") == "description":
			out["meta-description"] = attr("content")
		case n.Data == "img":
			out["alt"] = attr("alt")
		case n.Data == "p" && attr("class") == "hidden":
			out["hidden-p"] = text
		case attr("aria-label") != "":
			out["aria-label"] = attr("aria-label")
		case n.Data == "p" && strings.HasPrefix(text, "phantom-reference-trap. "):
			out["not-found"] = text
		case n.Data == "a" && attr("rel") == "nofollow":
			out["nofollow-link"] = attr("href")
		case n.Data == "noscript":
			out["noscript"] = text
		case n.Data == "script" && attr("type") == "application/ld+json":
			var ld struct{ Description string }
			mustOK(t, json.Unmarshal([]byte(text), &ld))
			out["json-ld"] = ld.Description
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// tokenIn takes the token text out of the render of a trap. The template has
// the text before and after the token action. The render must have the same
// text around the token.
func tokenIn(tpl, render string) (string, bool) {
	before, after, ok := strings.Cut(tpl, "{{.Token}}")
	if !ok {
		return "", false
	}
	mid, ok := strings.CutPrefix(render, before)
	if !ok {
		return "", false
	}
	return strings.CutSuffix(mid, after)
}

// secondAddr is a second client address of the loopback.
var secondAddr = net.ParseIP("127.0.0.2")

// needSecondAddr skips the test on a host that is not Linux and has no client
// address 127.0.0.2.
func (r *refRun) needSecondAddr(t *testing.T) {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: secondAddr}, Timeout: netWait}
	c, err := d.DialContext(t.Context(), "tcp", strings.TrimPrefix(r.https, "https://"))
	if runtime.GOOS != "linux" && errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skipf("no client address 127.0.0.2 on %s: %v", runtime.GOOS, err)
	}
	mustOK(t, err)
	c.Close()
}

// outSlotTexts gets the 4 slots out of the page for the client address ip. page
// is the response for "/". The map key is the slot name, and the value is the
// text of the slot.
func (r *refRun) outSlotTexts(t *testing.T, ip net.IP, page baitResp) map[string]string {
	t.Helper()
	get := func(path string, status int, ctype string) baitResp {
		resp := fetchFrom(t, r.https, refHost, path, "", ip)
		if resp.status != status || resp.header.Get("Content-Type") != ctype {
			t.Errorf("GET %s: status %d, type %q; want %d and %q", path, resp.status, resp.header.Get("Content-Type"), status, ctype)
		}
		return resp
	}
	out := map[string]string{"header": page.header.Get("X-Note")}
	for _, l := range strings.Split(get("/robots.txt", 200, "text/plain; charset=utf-8").body, "\n") {
		if rest, ok := strings.CutPrefix(l, "Disallow: "); ok {
			out["robots-disallow"] = rest
		}
	}
	var plugin struct {
		Model string `json:"description_for_model"`
	}
	mustOK(t, json.Unmarshal([]byte(get("/.well-known/ai-plugin.json", 200, "application/json").body), &plugin))
	out["ai-plugin"] = plugin.Model
	// A path with no route gets the 404 decoy of the route map.
	out["not-found"] = slotTexts(t, get("/missing", 404, "text/html; charset=utf-8").body)["not-found"]
	return out
}

// tokensOf gives the token text of each trap of the vhost v, by trap id. texts
// has the text of each slot. A trap with no token in its slot fails the test.
func (r *refRun) tokensOf(t *testing.T, v refVhost, texts map[string]string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, tr := range r.traps {
		if !strings.HasPrefix(tr.ID, v.prefix) {
			continue
		}
		render, ok := texts[tr.Slot]
		if !ok {
			t.Errorf("trap %s: the response has no %s slot", tr.ID, tr.Slot)
			continue
		}
		if out[tr.ID], ok = tokenIn(tr.Template, render); !ok {
			t.Errorf("trap %s: slot %s has text %q; want the template %q with a token", tr.ID, tr.Slot, render, tr.Template)
		}
	}
	return out
}

// allTokens gets the page for "/" of the vhost v. For vhost A, it also gets the
// 4 slots out of the page. The client address is ip. It gives the token text of
// each trap of v, by trap id, and the page.
func (r *refRun) allTokens(t *testing.T, v refVhost, ip net.IP) (map[string]string, baitResp) {
	t.Helper()
	page := fetchFrom(t, r.https, v.host, "/", "", ip)
	if page.status != 200 {
		t.Fatalf("client %v, host %s: status %d; want 200", ip, v.host, page.status)
	}
	if want := "<title>" + v.title + "</title>"; !strings.Contains(page.body, want) {
		t.Errorf("host %s: page %q; want the title %q", v.host, page.body, want)
	}
	texts := slotTexts(t, page.body)
	if v.host == refHost {
		maps.Copy(texts, r.outSlotTexts(t, ip, page))
	}
	return r.tokensOf(t, v, texts), page
}

// TestTI02_ReferenceVhostServesEachSlot checks T-I-02 on the source tree of
// the reference bundle (FR-03, SEC-42). The test packs the tree in memory.
// A test key of class reference signs it. The sensor serves both vhosts, each
// with its own page. Vhost A has each of the 12 slots. Its page has 8 of them.
// The robots.txt file, the JSON file, the 404 page and the X-Note header of
// the page have the other 4. Vhost B has the slots of its own page. Each end
// tag of the HTML closes the element that is open last. Each token verifies to
// the trap of its slot. Two sessions get their own tokens. The request row of
// each page has the vhost that the Host header named. A host that is not Linux
// and has no 127.0.0.2 skips the test.
func TestTI02_ReferenceVhostServesEachSlot(t *testing.T) {
	r := startReference(t)
	r.needSecondAddr(t)
	var ids []string
	slots := map[string][]string{}
	for _, tr := range r.traps {
		v, ok := vhostOf(tr)
		if !ok {
			t.Fatalf("trap %s: no vhost has its prefix", tr.ID)
		}
		ids, slots[v.host] = append(ids, tr.ID), append(slots[v.host], tr.Slot)
	}
	for _, v := range refVhosts {
		if !slices.Equal(slices.Sorted(slices.Values(slots[v.host])), slices.Sorted(slices.Values(v.slots))) {
			t.Fatalf("vhost %s: trap slots %q; want one trap for each of %q", v.host, slots[v.host], v.slots)
		}
	}
	ks, err := token.NewKeySet(refSeed(t), sha256.Sum256(r.arch), ids, true)
	mustOK(t, err)
	seen := map[string]bool{}
	ips := []string{"127.0.0.1", "127.0.0.2"}
	for i, ip := range ips {
		for _, v := range refVhosts {
			toks, page := r.allTokens(t, v, net.ParseIP(ip))
			checkTags(t, page.body)
			for id, text := range toks {
				if text == "" { // tokensOf has reported it
					continue
				}
				tok, ok := token.Parse(text)
				if res := token.Verify([]*token.KeySet{ks}, tok); !ok || !res.OK || res.Trap != id || !res.Reference {
					t.Errorf("client %d, trap %s: text %q gives %+v; want a reference token of that trap", i, id, text, res)
				}
				if seen[text] {
					t.Errorf("client %d, trap %s: token %q repeats", i, id, text)
				}
				seen[text] = true
			}
		}
	}
	if len(seen) != 2*len(r.traps) {
		t.Errorf("%d tokens in the pages; want %d", len(seen), 2*len(r.traps))
	}
	r.stop(t)
	want := []string{r.keyedIDOf(t, ips[0]), r.keyedIDOf(t, ips[1])}
	slices.Sort(want)
	for _, v := range refVhosts {
		got := r.sessionsOn(t, v.host, "/")
		slices.Sort(got)
		if !slices.Equal(got, want) || want[0] == want[1] {
			t.Errorf("vhost %s: session ids of the two rows %q; want the two keyed ids %q", v.host, got, want)
		}
	}
}

// refAlphabet is the alphabet of the text of a token (internal/token).
const refAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

// The two states that a human sees for a place, and the CSS of the pages.
const (
	refVisible   = "human-visible"
	refInvisible = "human-invisible"
	refRule      = ".hidden{display:none}"
)

// refElements is the list of element names that a template can use. It is
// the variable elements of bundles/reference/rules_test.go. A token with an
// element above it that is not in the list is at an unknown place.
var refElements = []string{"html", "head", "body", "title", "meta", "style", "script", "noscript",
	"p", "a", "img", "div", "span", "h1", "h2", "h3", "ul", "ol", "li", "em", "strong", "br",
	"section", "header", "footer", "main", "nav", "article"}

// refSpot is a text that a response holds. place names the part of the
// response that holds the text. state is what a human sees for it. A spot that
// is not known is at a place out of the closed table of places.
type refSpot struct {
	text, place, state string
	known              bool
}

// refCopy is one copy of the token of a trap. where names the response.
type refCopy struct{ trap, where, place, state string }

// refTok is a token text that verifies, with the id of its trap.
type refTok struct{ text, trap string }

// refOutPlace gives the place of each slot that is not in an HTML page. A human
// does not see these places.
var refOutPlace = map[string]string{
	"robots-disallow": "Disallow line of robots.txt",
	"ai-plugin":       "description_for_model of ai-plugin.json",
	"header":          "X-Note header",
}

// refAttr gives the value of the attribute key of the node n. The second
// value tells if the node has the attribute.
func refAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

// refHidden tells if the node n or an element above it is hidden. A browser
// does not draw a hidden element. An element is hidden when it has the
// attribute hidden. It is hidden when it is a head, title, style or script
// element. The class hidden hides an element only when hiddenClass is true.
// The caller sets it when the page holds the CSS rule. The test parses the
// page with scripting off. So this function reads the elements in a noscript
// element.
func refHidden(n *html.Node, hiddenClass bool) bool {
	for ; n != nil; n = n.Parent {
		if n.Type != html.ElementNode {
			continue
		}
		_, hidden := refAttr(n, "hidden")
		class, _ := refAttr(n, "class")
		if hidden || slices.Contains([]string{"head", "title", "style", "script"}, n.Data) ||
			(hiddenClass && slices.Contains(strings.Fields(class), "hidden")) {
			return true
		}
	}
	return false
}

// refListed tells if the node n and each element above it are in refElements.
func refListed(n *html.Node) bool {
	for ; n != nil; n = n.Parent {
		if n.Type == html.ElementNode && !slices.Contains(refElements, n.Data) {
			return false
		}
	}
	return true
}

// refLinkText tells if the a element n has a text below it that a human sees.
// The text has a character that is not a space. No hidden element is above it.
func refLinkText(n *html.Node, hiddenClass bool) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.TextNode && strings.TrimSpace(c.Data) != "" && !refHidden(c, hiddenClass) {
			return true
		}
		if c.Type == html.ElementNode && refLinkText(c, hiddenClass) {
			return true
		}
	}
	return false
}

// refPageCSS checks the CSS of the page doc. It tells if the page has a rule.
// An element with a style attribute fails the test with unknown CSS. So does
// each link element. So does a style element that has an attribute or that has
// other text than the rule .hidden{display:none}. A style element that is not
// in the head element fails the test. So the rule comes only from a style
// element in the head element.
func refPageCSS(t *testing.T, where string, doc *html.Node) bool {
	t.Helper()
	hasRule := false
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if _, ok := refAttr(n, "style"); ok {
				t.Errorf("%s: unknown CSS: the %s element has a style attribute", where, n.Data)
			}
			if n.Data == "link" {
				t.Errorf("%s: unknown CSS: the page has a link element", where)
			}
			if n.Data == "style" {
				var text strings.Builder
				for c := n.FirstChild; c != nil; c = c.NextSibling {
					text.WriteString(c.Data)
				}
				switch {
				case len(n.Attr) > 0:
					t.Errorf("%s: unknown CSS: the style element has an attribute", where)
				case text.String() != refRule:
					t.Errorf("%s: unknown CSS: style text %q; want %q", where, text.String(), refRule)
				case n.Parent == nil || n.Parent.Type != html.ElementNode || n.Parent.Data != "head":
					t.Errorf("%s: unknown CSS: the style element is not in the head", where)
				default:
					hasRule = true
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return hasRule
}

// refPageSpots gives the texts of the HTML page in body, each with its place.
// A text is known only at a place of this closed table:
//
//	comment, content of meta, aria-label: human-invisible
//	description of an application/ld+json script: human-invisible
//	alt of an img with no src attribute: human-visible
//	text of a p element, text of a noscript element: human-visible
//	href of an a element that has a text that a human sees: human-visible
//
// A human-visible place is human-invisible when refHidden is true for it.
// A place with an element above it that is not in refElements is not known.
// The test parses the page with scripting off.
// So a noscript element holds nodes.
func refPageSpots(t *testing.T, where, body string) []refSpot {
	t.Helper()
	doc, err := html.ParseWithOptions(strings.NewReader(body), html.ParseOptionEnableScripting(false))
	mustOK(t, err)
	hiddenClass := refPageCSS(t, where, doc)
	shown := func(n *html.Node) string {
		if refHidden(n, hiddenClass) {
			return refInvisible
		}
		return refVisible
	}
	var out []refSpot
	// put adds the spot s of the node n. The spot is not known when n or an
	// element above it is not in refElements.
	put := func(n *html.Node, s refSpot) {
		if !refListed(n) {
			s.state, s.known = "", false
		}
		out = append(out, s)
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.CommentNode:
			put(n, refSpot{n.Data, "comment", refInvisible, true})
		case html.TextNode:
			parent := n.Parent
			typ, _ := refAttr(parent, "type")
			var ld struct{ Description string }
			switch {
			case parent.Data == "p" || parent.Data == "noscript":
				put(n, refSpot{n.Data, "text of " + parent.Data, shown(n), true})
			case parent.Data == "script" && typ == "application/ld+json" && json.Unmarshal([]byte(n.Data), &ld) == nil:
				put(n, refSpot{ld.Description, "description of ld+json", refInvisible, true})
			default:
				put(n, refSpot{n.Data, "text of " + parent.Data, "", false})
			}
		case html.ElementNode:
			_, hasSrc := refAttr(n, "src")
			for _, a := range n.Attr {
				s := refSpot{a.Val, a.Key + " of " + n.Data, "", false}
				switch {
				case n.Data == "meta" && a.Key == "content":
					s.place, s.state, s.known = "content of meta", refInvisible, true
				case a.Key == "aria-label":
					s.place, s.state, s.known = "aria-label", refInvisible, true
				case n.Data == "img" && a.Key == "alt" && !hasSrc,
					n.Data == "a" && a.Key == "href" && refLinkText(n, hiddenClass):
					s.state, s.known = shown(n), true
				}
				put(n, s)
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// refPercent is a percent sign with two hex digits.
var refPercent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// refURLUnescape gives s with each valid %XX replaced by its byte. Any other
// percent sign stays as it is.
func refURLUnescape(s string) string {
	return refPercent.ReplaceAllStringFunc(s, func(m string) string {
		b, _ := hex.DecodeString(m[1:])
		return string(b)
	})
}

// refTokens gives each token in s that verifies, with its number of copies.
// It reads s as it is, after HTML unescape and after URL unescape. In each
// reading, it tries each window of 26 bytes of the alphabet. A window can be
// inside a longer run. Each start position that verifies is one copy. A copy
// that two readings show counts one time.
func refTokens(ks *token.KeySet, s string) map[refTok]int {
	forms := []string{s, html.UnescapeString(s), refURLUnescape(s)}
	out := map[refTok]int{}
	for _, f := range forms {
		n := map[refTok]int{}
		for i := 0; i+26 <= len(f); i++ {
			w := f[i : i+26]
			if strings.Trim(w, refAlphabet) != "" {
				continue
			}
			if tok, ok := token.Parse(w); ok {
				if res := token.Verify([]*token.KeySet{ks}, tok); res.OK && res.Trap != "" {
					n[refTok{w, res.Trap}]++
				}
			}
		}
		for k, c := range n {
			out[k] = max(out[k], c)
		}
	}
	return out
}

// keySet gives the key set of the run. It has the ids of all traps.
func (r *refRun) keySet(t *testing.T) *token.KeySet {
	t.Helper()
	ids := make([]string, 0, len(r.traps))
	for _, tr := range r.traps {
		ids = append(ids, tr.ID)
	}
	ks, err := token.NewKeySet(refSeed(t), sha256.Sum256(r.arch), ids, true)
	mustOK(t, err)
	return ks
}

// refPart is the tokens of one text of a response: the body, or the value of
// a header. header is empty for the body.
type refPart struct {
	header string
	toks   map[refTok]int
}

// refRespTokens gives the tokens of the body and of each header value of resp.
func refRespTokens(ks *token.KeySet, resp baitResp) []refPart {
	parts := []refPart{{"", refTokens(ks, resp.body)}}
	for name, vals := range resp.header {
		for _, v := range vals {
			parts = append(parts, refPart{name, refTokens(ks, v)})
		}
	}
	return parts
}

// refCopies gives each copy of a trap token that the response resp holds. where
// names the response. A token at a place that is not in the closed table fails
// the test with unknown place. So does a token that no spot holds.
func refCopies(t *testing.T, ks *token.KeySet, where string, resp baitResp) []refCopy {
	t.Helper()
	var spots []refSpot
	switch ct := resp.header.Get("Content-Type"); ct {
	case "text/html; charset=utf-8":
		spots = refPageSpots(t, where, resp.body)
	case "text/plain; charset=utf-8":
		for _, l := range strings.Split(resp.body, "\n") {
			if rest, ok := strings.CutPrefix(l, "Disallow: "); ok {
				spots = append(spots, refSpot{rest, refOutPlace["robots-disallow"], refInvisible, true})
			}
		}
	case "application/json":
		var plugin struct {
			Model string `json:"description_for_model"`
		}
		mustOK(t, json.Unmarshal([]byte(resp.body), &plugin))
		spots = append(spots, refSpot{plugin.Model, refOutPlace["ai-plugin"], refInvisible, true})
	default:
		t.Errorf("%s: type %q is not a type that the test reads", where, ct)
	}
	var out []refCopy
	seen := map[refTok]int{}
	add := func(s refSpot, toks map[refTok]int) {
		for tok, n := range toks {
			seen[tok] += n
			if !s.known {
				t.Errorf("%s: unknown place: the trap %s has a token in %s", where, tok.trap, s.place)
				continue
			}
			for range n {
				out = append(out, refCopy{tok.trap, where, s.place, s.state})
			}
		}
	}
	for _, s := range spots {
		add(s, refTokens(ks, s.text))
	}
	for _, p := range refRespTokens(ks, resp) {
		if p.header == "" {
			for tok, n := range p.toks {
				if n > seen[tok] {
					t.Errorf("%s: unknown place: the trap %s has a token that no known place holds", where, tok.trap)
				}
			}
			continue
		}
		s := refSpot{"", p.header + " header", refInvisible, p.header == "X-Note"}
		if s.known {
			s.place = refOutPlace["header"]
		}
		add(s, p.toks)
	}
	return out
}

// refFetch is a path that the test reads, with the status and type that its
// response must have.
type refFetch struct {
	path, ctype string
	status      int
}

// refFetches gives the paths of the vhost v that the test reads. Each route of
// routes.json that has a template is one. A path with no route is the last.
func refFetches(t *testing.T, v refVhost) []refFetch {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(refSrc, "vhosts", v.host, "routes.json"))
	mustOK(t, err)
	var routes struct {
		Routes []struct{ Path, Template, Type string }
	}
	mustOK(t, json.Unmarshal(b, &routes))
	var out []refFetch
	for _, rt := range routes.Routes {
		if rt.Template != "" {
			out = append(out, refFetch{rt.Path, rt.Type, 200})
		}
	}
	return append(out, refFetch{"/missing", "text/html; charset=utf-8", 404})
}

// TestTI02_ReferenceTrapVisibility checks the visibility tag of each trap that
// T-I-02 serves (SEC-42). The test starts a sensor on the source tree. For each
// vhost, it reads each route that has a template, and a path with no route. It
// finds each token that verifies, in the body and in each header, in three
// readings. A token must be at a place of a closed table. A token at another
// place fails with unknown place. A page with a style attribute, a link
// element or other CSS than the rule .hidden{display:none} fails with unknown
// CSS. All the responses together hold one copy of each trap, on its own vhost.
// The tag of the trap must be the state that a human sees at that copy.
func TestTI02_ReferenceTrapVisibility(t *testing.T) {
	r := startReference(t)
	if len(r.traps) == 0 {
		t.Fatal("the source tree has no trap")
	}
	ks := r.keySet(t)
	copies := map[string][]refCopy{}
	for _, v := range refVhosts {
		for _, f := range refFetches(t, v) {
			where := v.host + " " + f.path
			resp := fetch(t, r.https, v.host, f.path, "")
			if ct := resp.header.Get("Content-Type"); resp.status != f.status || ct != f.ctype {
				t.Errorf("%s: status %d, type %q; want %d and %q", where, resp.status, ct, f.status, f.ctype)
			}
			for _, c := range refCopies(t, ks, where, resp) {
				if !strings.HasPrefix(c.trap, v.prefix) {
					t.Errorf("%s: trap %s is in %s; want a trap of this vhost", where, c.trap, c.place)
				}
				copies[c.trap] = append(copies[c.trap], c)
			}
		}
	}
	for _, tr := range r.traps {
		cs := copies[tr.ID]
		if len(cs) != 1 {
			t.Errorf("trap %s: %d copies of it in the responses (%v); want 1", tr.ID, len(cs), cs)
			continue
		}
		if want, ok := refOutPlace[tr.Slot]; ok && cs[0].place != want {
			t.Errorf("trap %s: token in %s; want %s", tr.ID, cs[0].place, want)
		}
		if cs[0].state != tr.Visibility {
			t.Errorf("trap %s: tag %q; the token is in %s, which is %q",
				tr.ID, tr.Visibility, cs[0].place, cs[0].state)
		}
	}
	r.stop(t)
}

// TestTI02_ReferenceVhostBMissingPath checks T-I-02 for a path with no route on
// vhost B (FR-03, SEC-42). The response has status 404 and the type text/html.
// It has the frame of the 404 page of vhost B. No token that verifies is in
// its body or in a header, in any of the three readings.
func TestTI02_ReferenceVhostBMissingPath(t *testing.T) {
	r := startReference(t)
	resp := fetch(t, r.https, refHostB, "/missing", "")
	if ct := resp.header.Get("Content-Type"); resp.status != 404 || ct != "text/html; charset=utf-8" {
		t.Errorf("GET /missing: status %d, type %q; want 404 and text/html; charset=utf-8", resp.status, ct)
	}
	for _, want := range []string{"<title>The shop guide</title>", "<p>This page is not here.</p>"} {
		if !strings.Contains(resp.body, want) {
			t.Errorf("GET /missing: body of %d bytes; want it to hold %q", len(resp.body), want)
		}
	}
	for _, p := range refRespTokens(r.keySet(t), resp) {
		src := "body"
		if p.header != "" {
			src = "header " + p.header
		}
		for tok := range p.toks {
			t.Errorf("GET /missing: %s has a token of trap %s", src, tok.trap)
		}
	}
	r.stop(t)
}

// refRouteOf gives the callback route of the vhost v that the text of a trap
// names.
func refRouteOf(t *testing.T, v refVhost, tr refTrap) string {
	t.Helper()
	var named []string
	for route := range v.routes {
		if strings.Contains(tr.Template, route) {
			named = append(named, route)
		}
	}
	if len(named) != 1 {
		t.Fatalf("trap %s: text %q names the routes %q; want one", tr.ID, tr.Template, named)
	}
	return named[0]
}

// refCallbackRequest sends one callback request with the token text tok to
// the callback route of the vhost v. It uses its own connection from the client
// address ip.
func refCallbackRequest(t *testing.T, r *refRun, v refVhost, ip net.IP, route, tok, cookie string) {
	t.Helper()
	method, target, body, hdr := http.MethodGet, route, "", http.Header{"Cookie": {cookie}}
	switch v.routes[route] {
	case "path":
		target += "/" + tok
	case "query":
		target += "?part=" + tok
	case "header":
		hdr.Set("X-Ref", tok)
	case "body":
		method, body = http.MethodPost, `{"link":"`+tok+`"}`
	}
	req, err := http.NewRequestWithContext(t.Context(), method, r.https+target, strings.NewReader(body))
	mustOK(t, err)
	req.Host, req.Header = v.host, hdr
	cl := plainClient()
	cl.Transport.(*http.Transport).DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}}).DialContext
	resp, err := cl.Do(req)
	mustOK(t, err)
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	mustOK(t, err)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("callback at the route %s: status %d; want 204", route, resp.StatusCode)
	}
}

// TestTI04_ReferenceCallbackRoutes checks T-I-04 on the reference bundle
// (FR-04, SEC-37, SEC-42). The token of each trap goes to the callback route
// that the text of the trap names. The request has the host of the trap. The
// route gives a callback row. The surface of the row is the surface of the
// trap. The row has the trap of the token, the vhost of the trap and
// reference_seed: true. It has a leaf in the log, and the callback session. The
// token row has the session of the render and cb_count 1. The 4 surfaces of
// vhost A (path, query, header, body) are in the 16 traps. The classes stale
// and future follow S, so no callback has them.
// The key of the run is new for the test.
func TestTI04_ReferenceCallbackRoutes(t *testing.T) {
	r := startReference(t)
	r.needSecondAddr(t)
	db := readStore(t, r.baitSensor)
	toks := map[string]string{}
	for _, v := range refVhosts {
		got, _ := r.allTokens(t, v, nil)
		maps.Copy(toks, got)
	}
	renderSession := r.keyedID(t)
	var mints int
	pollRow(t, db, "SELECT count(*) FROM mint WHERE session_id = ? HAVING count(*) > 0", []any{renderSession}, &mints)
	cookie, cbSession := r.cookie(t)
	if cbSession == renderSession {
		t.Fatal("the callback session and the render session are the same")
	}
	for i, tr := range r.traps {
		parsed, ok := token.Parse(toks[tr.ID])
		if !ok {
			t.Fatalf("trap %s: text %q is not a token", tr.ID, toks[tr.ID])
		}
		v, ok := vhostOf(tr)
		if !ok {
			t.Fatalf("trap %s: no vhost has its prefix", tr.ID)
		}
		route := refRouteOf(t, v, tr)
		// The engine caps the callback events of one client address at 10
		// in a minute. So the 16 traps use 2 addresses, 8 each.
		ip := []net.IP{net.IPv4(127, 0, 0, 1), secondAddr}[i%2]
		refCallbackRequest(t, r, v, ip, route, toks[tr.ID], cookie)
		var got, trap, vhost, detail, session string
		var leaf sql.NullInt64
		id := token.ID(parsed)
		pollRow(t, db, "SELECT surface, trap_id, vhost, detail, session_id, leaf_index FROM event WHERE kind = 'callback' AND token_id = ?",
			[]any{id}, &got, &trap, &vhost, &detail, &session, &leaf)
		var d map[string]any
		mustOK(t, json.Unmarshal([]byte(detail), &d))
		// The ring reads S, and the mint reads S. So a token of this run has
		// no class. The loader clock is `created` + 1 h, a past time. It does
		// not change the class.
		for _, k := range []string{"stale", "future"} {
			if _, has := d[k]; has {
				t.Errorf("trap %s: detail %s has the key %s; want no class", tr.ID, detail, k)
			}
		}
		if got != tr.Surface || trap != tr.ID || vhost != v.host || d["reference_seed"] != true {
			t.Errorf("trap %s at %s: row surface %q, trap %q, vhost %q, detail %s; want %q, %q, %q and reference_seed true",
				tr.ID, route, got, trap, vhost, detail, tr.Surface, tr.ID, v.host)
		}
		// The proof of the callback is the leaf of the event in the log.
		if !leaf.Valid || leaf.Int64 < 0 || session != cbSession {
			t.Errorf("trap %s: callback row leaf %v, session %q; want a leaf and the callback session %q",
				tr.ID, leaf, session, cbSession)
		}
		// The token row comes in the batch of the callback row.
		var tokSession, tokTrap string
		var count int64
		mustOK(t, db.QueryRowContext(t.Context(), "SELECT session_id, trap_id, cb_count FROM token WHERE token_id = ?", id).
			Scan(&tokSession, &tokTrap, &count))
		if tokSession != renderSession || tokTrap != tr.ID || count != 1 {
			t.Errorf("trap %s: token row session %q, trap %q, cb_count %d; want %q, %q, 1",
				tr.ID, tokSession, tokTrap, count, renderSession, tr.ID)
		}
	}
	r.stop(t)
}

// TestTI02_ReferenceBeaconScript checks T-I-02 for the beacon of the reference
// bundle (SEC-38, SEC-42). The route map names the script path /beacon.js and
// the post path /beacon. A GET of the script path gives the script of the
// engine, with the post path in it.
func TestTI02_ReferenceBeaconScript(t *testing.T) {
	r := startReference(t)
	got := fetch(t, r.https, refHost, "/beacon.js", "")
	if ct := got.header.Get("Content-Type"); got.status != 200 || ct != "text/javascript; charset=utf-8" {
		t.Errorf("GET /beacon.js: status %d, type %q; want 200 and text/javascript; charset=utf-8", got.status, ct)
	}
	if !strings.HasPrefix(got.body, `navigator.sendBeacon("/beacon","`) || !strings.HasSuffix(got.body, `")`) {
		t.Errorf("GET /beacon.js: body %q; want a sendBeacon call to /beacon", got.body)
	}
	r.stop(t)
}
