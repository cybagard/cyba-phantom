package bundle

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cybagard/cyba-phantom/internal/event"
)

// slotsOf gives the headers member of a route with one slot for each name.
func slotsOf(names ...string) string {
	var s []string
	for _, n := range names {
		s = append(s, `{"name":"`+n+`","trap":"t"}`)
	}
	return `"headers":[` + strings.Join(s, ",") + `]`
}

// T-U-08: a load that fails at the route step gives one bundle_rejected event.
// The reason is content_invalid. The detail has the fixed members only. The log
// line has the same members. No marker text of the route map is in the record,
// the log or the error. The marker is in an unknown member name, a path and a
// template name. Each marker has an ESC byte in the JSON text.
func TestTU08RouteRejectionEvent(t *testing.T) {
	mark := markerName + markerData + `\u001b`
	route := func(path, tmpl string) string {
		return `{"routes":[{"path":"` + path + `","template":"` + tmpl + `",` + ty + `}]}`
	}
	for name, text := range map[string]string{
		"member name":   `{"routes":[{` + pa + `,` + ti + `,` + ty + `}],"` + mark + `":1}`,
		"path":          route("/"+mark, hostDir+"index.tmpl"),
		"template name": route("/a", hostDir+mark+".tmpl"),
	} {
		t.Run(name, func(t *testing.T) {
			e := running(t)
			p := e.observe(e.l)
			arch := build(append([]ent{tf("manifest.json", mf(ver(3)))}, site(text)...)...)
			e.write("bundle/current.cbnd", arch)
			e.write("bundle/current.sig", e.sign(arch))
			_, err := e.l.LoadFrom(SourceFetch)
			evs, raw := p.take(t)
			lines := logLines(t, p.buf.String())
			if err != ErrContentInvalid || len(evs) != 1 || len(lines) != 1 {
				t.Fatalf("err %v, %d events, %d log lines; want content_invalid, 1, 1", err, len(evs), len(lines))
			}
			if evs[0].Kind() != event.KindBundleRejected {
				t.Errorf("kind %v", evs[0].Kind())
			}
			want := map[string]string{"source": "fetch", "sha256": fileSum(t, e), "reason": "content_invalid"}
			if got := detail(t, evs[0]); !maps.Equal(got, want) {
				t.Errorf("detail %v, want %v", got, want)
			}
			logWant := map[string]string{"level": "WARN", "msg": "bundle rejected"}
			maps.Copy(logWant, want)
			if !maps.Equal(lines[0], logWant) {
				t.Errorf("log %v, want %v", lines[0], logWant)
			}
			for _, s := range []string{raw[0], p.buf.String(), err.Error()} {
				for _, m := range []string{markerName, markerData, "\x1b", `\u001b`, `\x1b`} {
					if strings.Contains(s, m) {
						t.Errorf("marker %q in %q", m, s)
					}
				}
			}
		})
	}
}

// T-U-08: a bundle gives exactly one code. The steps run in this order: the
// template parse, the execution check, the route map, the seed.
func TestTU08StepOrder(t *testing.T) {
	badRoutes := tf(hostDir+routeMapName, "x")
	seeded := func(e *env) { e.l = e.seedLoader(nil) }
	for _, text := range []string{"{{if}}", "{{.Title}}"} {
		loadRaw(t, ErrTemplateParse, nil, tf(vhostFile, text), badRoutes)
	}
	// A good route map gives the seed error, so the seed step does refuse.
	loadRaw(t, ErrSeedInvalid, seeded, tf(vhostFile, "ok"), tf(hostDir+routeMapName, routeJSON(vhostFile)))
	loadRaw(t, ErrContentInvalid, seeded, tf(vhostFile, "ok"), badRoutes)
}

// T-U-08: these names are not on the list of slot names. Each one, in any
// ASCII case, gives content_invalid.
func TestTU08HeaderSlotNamesRefused(t *testing.T) {
	for _, n := range []string{
		"X-Content-Type-Options", "X-Frame-Options", "X-XSS-Protection", "X-Sendfile",
		"X-content-type-options", "X-frame-options", "X-xss-protection", "X-sendfile",
		"X-CONTENT-TYPE-OPTIONS", "X-FRAME-OPTIONS", "X-XSS-PROTECTION", "X-SENDFILE",
		"x-frame-options", "x-sendfile",
		"X-Accel-Redirect", "x-accel-buffering", "X-ACCEL-Buffering", "X-accel-x", "X-Accel-",
		"X-Forwarded-For", "X-FORWARDED-HOST", "X-forwarded-proto", "x-forwarded-for", "X-Forwarded-",
		"X-Sendfile2", "X-Sendfile-Type", "X-LIGHTTPD-send-file", "X-Lighttpd-Send-File",
		"X-Reproxy-URL", "x-reproxy-expected-size", "X-Lighttpd-", "X-Reproxy-",
		"X-REPROXY-URL", "X-reproxy-expected-size", "X-sendfile2",
	} {
		refuse(t, doc(pa, ti, ty, slotsOf(n)))
	}
}

// T-U-08: a name that is off the list gives content_invalid. This holds for a
// name near a listed or reserved name. It holds for a Cyrillic letter. It holds
// for the long s, which folds to s in Unicode.
func TestTU08HeaderSlotNamesOffList(t *testing.T) {
	for _, n := range []string{
		"X-A", "X-Notes", "X-Note-", "X-Content-Type-Options", "X-Sendfile", "X-Accel-Redirect",
		"X-LiteSpeed-Location", "X-Proxy-Redirect",
		"X-NoteX", "XNote", "X_Note", "X-Not", "X-Request-ID2", "-X-Note", "Note", " X-Note", "X-Note ",
		"X-N\u043ete", "X-Not\u0435", "X-Reque\u017ft-Id", "X-Serve\u017f-By",
		"X-Accel", "X-Accelerate", "X-Forwarded", "X-ForwardedFor", "X-Frame-Options2",
		"X-Content-Type-Option", "X-Content-Type-Options2", "X-XSS-Protection2", "X-Sendfil", "X-Acce-l",
		"X-Lighttpd", "X-Reproxy", "X-Lighttpdx", "X-Reproxyx", "X-Real-IP", "X-Original-URL", "X-Rewrite-URL",
	} {
		refuse(t, doc(pa, ti, ty, slotsOf(n)))
	}
}

// listed are the 6 names of the list, written in full. Thus a change of
// slotNames shows in the tests.
var listed = []string{"X-Note", "X-Powered-By", "X-Generator", "X-Request-Id", "X-Runtime", "X-Served-By"}

// T-U-08: each of the 6 listed names loads, in each ASCII case that the test
// tries. A slot keeps the name as the bundle spells it.
func TestTU08HeaderSlotNamesListed(t *testing.T) {
	if !slices.Equal(slotNames, listed) {
		t.Fatalf("slotNames %q, want %q", slotNames, listed)
	}
	for _, n := range listed {
		for _, v := range []string{n, strings.ToLower(n), strings.ToUpper(n), strings.ToUpper(n[:3]) + strings.ToLower(n[3:])} {
			t.Run(v, func(t *testing.T) {
				b := loadRaw(t, nil, nil, site(doc(pa, ti, ty, slotsOf(v)))...)
				rm, _ := b.Routes("h.example")
				if got := rm.Routes[0].Headers; len(got) != 1 || got[0] != (HeaderSlot{v, "t"}) {
					t.Errorf("headers %+v, want one slot %q", got, v)
				}
			})
		}
	}
}

// T-U-08: a route has 1 to 4 header slots. 5 slots with 5 listed names give
// content_invalid. 4 slots with 4 listed names load.
func TestTU08HeaderSlotCount(t *testing.T) {
	refuse(t, doc(pa, ti, ty, slotsOf(listed[:5]...)), doc(pa, ti, ty, slotsOf(listed...)),
		doc(pa, ti, ty, `"headers":[]`))
	for n := 1; n <= 4; n++ {
		loadRaw(t, nil, nil, site(doc(pa, ti, ty, slotsOf(listed[:n]...)))...)
	}
	loadRaw(t, nil, nil, site(doc(pa, ti, ty, slotsOf(listed[2:]...)))...)
}

// T-U-08: two header slots of one route with names that are equal in ASCII case
// give content_invalid. The same name in two routes loads.
func TestTU08HeaderSlotDuplicates(t *testing.T) {
	for _, names := range [][]string{
		{"X-Note", "X-NOTE"}, {"X-Note", "x-note"}, {"X-Note", "X-Note"}, {"X-Powered-By", "x-POWERED-by"},
		{"X-Note", "X-Runtime", "X-Generator", "x-note"}, {"X-Note", "X-Runtime", "x-runtime"},
		{"X-Note", "X-Runtime", "X-Generator", "X-Served-By", "X-Note"},
	} {
		refuse(t, doc(pa, ti, ty, slotsOf(names...)))
	}
	other := fmt.Sprintf(`{"path":"/b",%s,%s,%s}`, ti, ty, slotsOf("X-Note"))
	for _, text := range []string{
		doc(pa, ti, ty, slotsOf("X-Note", "X-Runtime")),
		doc(pa, ti, ty, slotsOf("X-Note", "X-Runtime", "X-Generator", "X-Served-By")),
		rt(`{`+pa+`,`+ti+`,`+ty+`,`+slotsOf("X-Note")+`}`, other),
	} {
		loadRaw(t, nil, nil, site(text)...)
	}
}

// cbDoc gives a route map with one callback route at /a. The route has the
// callback object cb and these other members.
func cbDoc(cb string, more ...string) string {
	return doc(append([]string{pa, `"callback":` + cb}, more...)...)
}

// loads loads each route map and fails when one is refused.
func loads(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		t.Run(fmt.Sprintf("%.200s", text), func(t *testing.T) { loadRaw(t, nil, nil, site(text)...) })
	}
}

// T-U-25: a callback of 1 to 4 positions loads, and the parsed positions are
// kept. A route with no asset answers with no body and has no type.
func TestTU25CallbackPositions(t *testing.T) {
	for cb, want := range map[string]Callback{
		`{"segment":true}`:         {Segment: true},
		`{"query":"q"}`:            {Query: "q"},
		`{"header":"X-H"}`:         {Header: "X-H"},
		`{"body":"b_-9"}`:          {Body: "b_-9"},
		`{"body":"b","query":"q"}`: {Query: "q", Body: "b"},
		`{"segment":true,"query":"q","header":"X-H","body":"b"}`: {true, "q", "X-H", "b"},
	} {
		t.Run(cb, func(t *testing.T) {
			b := loadRaw(t, nil, nil, site(cbDoc(cb))...)
			rm, _ := b.Routes("h.example")
			if got := rm.Routes[0]; got.Callback == nil || *got.Callback != want || got.Asset != "" || got.Type != "" {
				t.Errorf("route %+v, want callback %+v and no asset", got, want)
			}
		})
	}
}

// T-U-25: a callback route with an asset and a type loads and keeps both.
func TestTU25CallbackAsset(t *testing.T) {
	b := loadRaw(t, nil, nil, site(cbDoc(`{"query":"q"}`, png, `"type":"image/png"`))...)
	rm, _ := b.Routes("h.example")
	if r := rm.Routes[0]; r.Asset != hostDir+"a.png" || r.Type != "image/png" {
		t.Errorf("route %+v", r)
	}
}

// T-U-25: a callback that is not an object of 1 to 4 valid positions gives
// content_invalid.
func TestTU25CallbackRefused(t *testing.T) {
	for _, cb := range []string{
		`{}`, `null`, `true`, `"query"`, `[]`, `1`, `[{"query":"q"}]`,
		`{"segment":false}`, `{"segment":"true"}`, `{"segment":1}`, `{"segment":null}`, `{"segment":false,"query":"q"}`,
		`{"Segment":true}`, `{"Query":"q"}`, `{"other":"q"}`, `{"query":"q","other":"q"}`,
		`{"query":"q","query":"r"}`, `{"segment":true,"segment":true}`,
		`{"query":null}`, `{"query":1}`, `{"body":null}`, `{"header":null}`,
	} {
		refuse(t, cbDoc(cb))
	}
}

// T-U-25: query and body need 1 to 32 bytes of A-Z a-z 0-9 _ -.
func TestTU25CallbackParamForm(t *testing.T) {
	for _, member := range []string{"query", "body"} {
		for _, v := range []string{"a", strings.Repeat("a", 32), "A-z_09"} {
			loads(t, cbDoc(`{"`+member+`":"`+v+`"}`))
		}
		for _, v := range []string{"", strings.Repeat("a", 33), "a b", "a.b", "a/b", "a=b", "aé", `a\u0000`} {
			refuse(t, cbDoc(`{"`+member+`":"`+v+`"}`))
		}
	}
}

// T-U-25: the header position keeps the old name rule. A name off the list of
// header slot names loads. The refused names and starts stay refused, in each
// ASCII case.
func TestTU25CallbackHeaderName(t *testing.T) {
	for _, n := range []string{"X-A", "X-Request-Token", "X-REQUEST-TOKEN", "X-Accel", "X-Forwarded", "X-Lighttpd", "X-Reproxy",
		"X-" + strings.Repeat("a", 32), "X-Note"} {
		loads(t, cbDoc(`{"header":"`+n+`"}`))
	}
	for _, n := range []string{"X-", "A", "Y-A", "X-Frame-Options", "x-frame-options", "X-Accel-A", "X-Forwarded-For", "X-a b", "X-" + strings.Repeat("a", 33),
		"X-Content-Type-Options", "x-content-type-options", "X-CONTENT-TYPE-OPTIONS", "X-XSS-Protection", "X-xss-protection",
		"X-Sendfile", "X-Sendfile2", "x-lighttpd-a", "X-Lighttpd-", "X-Reproxy-URL", "x-reproxy-", "X-SENDFILE2", "X-LIGHTTPD-a", "X-reproxy-url",
		"X-Accel-Redirect", "x-accel-redirect", "X-ACCEL-REDIRECT", "x-forwarded-for", "X-FORWARDED-FOR", "X-Forwarded-Host",
		"x-sendfile", "X-SENDFILE", "X-Sendfile-Type", "X-REPROXY-URL", "X-Lighttpd-Send-File", "x-lighttpd-send-file",
		"X-FRAME-OPTIONS", "x-xss-protection", "X-XSS-PROTECTION", "X-LIGHTTPD-SEND-FILE", "x-accel-buffering",
		"X_A", "X-a_b", "X-é", "x-A", "X-a.b"} {
		refuse(t, cbDoc(`{"header":"`+n+`"}`))
	}
}

// T-U-25: a callback route has no template and no headers. It has an asset
// and a type, or no asset and no type.
func TestTU25CallbackRouteForm(t *testing.T) {
	cb := `{"query":"q"}`
	refuse(t,
		cbDoc(cb, ti, ty), cbDoc(cb, ti), cbDoc(cb, png, ty, slotsOf("X-Note")), cbDoc(cb, slotsOf("X-Note")),
		cbDoc(cb, ty), cbDoc(cb, png), cbDoc(cb, `"asset":"`+hostDir+`none.png"`, ty),
		cbDoc(cb, png, `"type":"text/x"`), cbDoc(cb, `"asset":"`+hostDir+`index.tmpl"`, ty),
		cbDoc(cb, `"type":"image/png"`), cbDoc(cb, `"template":null`),
	)
	loads(t, cbDoc(cb), cbDoc(cb, png, ty))
}

// T-U-25: a route with no callback keeps its rules.
func TestTU25NoCallbackKeepsRules(t *testing.T) {
	refuse(t, doc(pa, ty), doc(pa, ti), doc(pa, ti, png, ty), doc(pa, `"callback":null`, ti, ty))
	loads(t, doc(pa, ti, ty), doc(pa, png, ty))
}

// beaconDoc gives a route map with the routes and then a beacon.
func beaconDoc(beacon string, routes ...string) string {
	return strings.TrimSuffix(rt(routes...), "}") + `,"beacon":` + beacon + `}`
}

// T-U-25: a beacon with two valid paths loads, also before the routes in the
// JSON text.
func TestTU25BeaconLoads(t *testing.T) {
	route := `{` + pa + `,` + ti + `,` + ty + `}`
	seg := `{"path":"/s","callback":{"segment":true}}`
	cbRoute := `{"path":"/c","callback":{"query":"q"}}`
	text := beaconDoc(`{"script":"/b.js","post":"/b/p"}`, route, seg)
	loads(t, text, beaconDoc(`{"post":"/b/p","script":"/b.js"}`, route, seg),
		`{"beacon":{"script":"/b.js","post":"/b/p"},"routes":[`+route+`,`+seg+`]}`,
		beaconDoc(`{"script":"/b.js","post":"/b/p"}`, route, cbRoute),
		// Below a route with no segment position.
		beaconDoc(`{"script":"/a/x","post":"/a/y/z"}`, route),
		beaconDoc(`{"script":"/c/x","post":"/c/y"}`, route, cbRoute),
		// Only the start of a name is shared, not a whole segment.
		beaconDoc(`{"script":"/sx","post":"/s.js"}`, route, seg),
	)
	b := loadRaw(t, nil, nil, site(text)...)
	if rm, _ := b.Routes("h.example"); rm.Beacon == nil || *rm.Beacon != (Beacon{"/b.js", "/b/p"}) {
		t.Errorf("beacon %+v", rm.Beacon)
	}
}

// T-U-25: a beacon is refused when it is not an object with the two paths.
// It is refused when a path has an invalid form or is a route path.
func TestTU25BeaconRefused(t *testing.T) {
	route := `{` + pa + `,` + ti + `,` + ty + `}`
	for _, b := range []string{
		`null`, `true`, `"/b"`, `[]`, `{}`, `{"script":"/b"}`, `{"post":"/b"}`,
		`{"script":"/b","post":null}`, `{"script":null,"post":"/b"}`, `{"script":"/b","post":1}`,
		`{"script":"/b","post":"/c","other":"/d"}`, `{"Script":"/b","post":"/c"}`,
		`{"script":"/b","script":"/d","post":"/c"}`,
		`{"script":"/b","post":"/b"}`,
		`{"script":"b","post":"/c"}`, `{"script":"/b","post":""}`, `{"script":"/b/","post":"/c"}`,
		`{"script":"/b","post":"/c//d"}`, `{"script":"/b","post":"/c/../d"}`, `{"script":"/b?x","post":"/c"}`,
		`{"script":"/b","post":"/` + strings.Repeat("c", 256) + `"}`,
		`{"script":"/a","post":"/c"}`, `{"script":"/c","post":"/a"}`,
	} {
		refuse(t, beaconDoc(b, route))
	}
	cbRoute := `{"path":"/k","callback":{"query":"q"}}`
	refuse(t, beaconDoc(`{"script":"/k","post":"/c"}`, route, cbRoute), beaconDoc(`{"script":"/c","post":"/k"}`, cbRoute, route))
	// The beacon before the routes does not change the result.
	refuse(t, `{"beacon":{"script":"/a","post":"/c"},"routes":[`+route+`]}`)
}

// T-U-25: a beacon path below the path of a route that has a segment position
// is refused, at any depth. Each path but "/" is below the root route.
func TestTU25BeaconBelowSegment(t *testing.T) {
	seg := `{"path":"/s","callback":{"segment":true}}`
	segDeep := `{"path":"/s/t","callback":{"segment":true,"query":"q"}}`
	root := `{"path":"/","callback":{"segment":true}}`
	for _, c := range []struct{ b, routes string }{
		{`{"script":"/s/x","post":"/c"}`, seg},
		{`{"script":"/c","post":"/s/x"}`, seg},
		{`{"script":"/s/x/y","post":"/c"}`, seg},
		{`{"script":"/s/t/x","post":"/c"}`, segDeep},
		{`{"script":"/s/t/x","post":"/c"}`, seg + "," + segDeep},
		{`{"script":"/x","post":"/c"}`, root},
		{`{"script":"/c","post":"/x/y"}`, root},
	} {
		refuse(t, beaconDoc(c.b, c.routes), `{"beacon":`+c.b+`,"routes":[`+c.routes+`]}`)
	}
	// A path above a deeper segment route is not below it.
	loads(t, beaconDoc(`{"script":"/s/x","post":"/c"}`, segDeep))
	// A beacon path "/" is the path of the root route.
	refuse(t, beaconDoc(`{"script":"/","post":"/c"}`, root))
	loads(t, beaconDoc(`{"script":"/x","post":"/c"}`, `{"path":"/","callback":{"query":"q"}}`))
}

// T-U-25: a caller cannot change the kept callback or beacon through the copy
// that Routes returns.
func TestTU25RoutesCopy(t *testing.T) {
	text := beaconDoc(`{"script":"/b.js","post":"/b/p"}`, `{"path":"/s","callback":{"segment":true,"query":"q"}}`)
	b := loadRaw(t, nil, nil, site(text)...)
	rm, _ := b.Routes("h.example")
	rm.Routes[0].Callback.Query = "changed"
	rm.Routes[0].Callback.Segment = false
	rm.Beacon.Script = "/changed"
	rm.Beacon.Post = "/changed"
	again, _ := b.Routes("h.example")
	if cb := *again.Routes[0].Callback; cb != (Callback{Segment: true, Query: "q"}) {
		t.Errorf("callback %+v changed", cb)
	}
	if *again.Beacon != (Beacon{"/b.js", "/b/p"}) {
		t.Errorf("beacon %+v changed", *again.Beacon)
	}
}

// capEnts gives the files of a bundle with n callback routes in total, in route
// maps of maxRoutes routes. With members set, the first route map also has a
// not_found member and a beacon.
func capEnts(n int, members bool) []ent {
	var ents []ent
	for i := 0; n > 0; i++ {
		dir := fmt.Sprintf("vhosts/v%d.example/", i)
		k := min(n, maxRoutes)
		n -= k
		rs := make([]string, k)
		for j := range rs {
			rs[j] = fmt.Sprintf(`{"path":"/%d","callback":{"query":"q"}}`, j)
		}
		text := rt(rs...)
		if members && i == 0 {
			text = strings.TrimSuffix(text, "}") + `,"not_found":"` + dir + `n.tmpl","beacon":{"script":"/b.js","post":"/b/p"}}`
			ents = append(ents, tf(dir+"n.tmpl", "n"))
		}
		ents = append(ents, tf(dir+routeMapName, text))
	}
	return ents
}

// T-U-08: the loader refuses a bundle with more than maxBundleRoutes routes in
// all route maps. The error is content_invalid. The running bundle does not
// change. A bundle with exactly that number loads. A not_found member and a
// beacon are not routes.
func TestTU08RouteCap(t *testing.T) {
	routes := func(b *Bundle) (n int) {
		for _, h := range b.Vhosts() {
			rm, _ := b.Routes(h)
			n += len(rm.Routes)
		}
		return n
	}
	for name, members := range map[string]bool{"routes only": false, "with not_found and beacon": true} {
		t.Run(name, func(t *testing.T) {
			b := loadRaw(t, nil, nil, capEnts(maxBundleRoutes, members)...)
			if n := routes(b); n != maxBundleRoutes {
				t.Errorf("%d routes loaded, want %d", n, maxBundleRoutes)
			}
			if rm, _ := b.Routes("v0.example"); members && (rm.NotFound == "" || rm.Beacon == nil) {
				t.Errorf("not_found %q, beacon %v", rm.NotFound, rm.Beacon)
			}
			loadRaw(t, ErrContentInvalid, nil, capEnts(maxBundleRoutes+1, members)...)
		})
	}
}

// jsMIMETypes is the JavaScript MIME type list of the WHATWG MIME Sniffing
// standard.
var jsMIMETypes = []string{
	"application/ecmascript", "application/javascript", "application/x-ecmascript",
	"application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0",
	"text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4",
	"text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript",
}

// T-S-42 (SEC-50): no route type is a JavaScript MIME type. The compare uses
// the essence of the type: the part before ";", trimmed, in lower case.
func TestTS42_NoJavaScriptRouteType(t *testing.T) {
	for _, rtype := range routeTypes {
		essence, _, _ := strings.Cut(rtype, ";")
		essence = strings.ToLower(strings.TrimSpace(essence))
		if slices.Contains(jsMIMETypes, essence) {
			t.Errorf("route type %q has the JavaScript MIME type %q", rtype, essence)
		}
	}
}

// T-S-42 (SEC-50): a header slot named Content-Security-Policy, in any case, is
// content_invalid.
func TestTS42_CSPHeaderSlotRefused(t *testing.T) {
	for _, n := range []string{"Content-Security-Policy", "content-security-policy", "CONTENT-SECURITY-POLICY", "Content-security-policy"} {
		refuse(t, doc(pa, ti, ty, slotsOf(n)))
	}
}

// T-S-42 (SEC-50): a beacon path with a byte outside A-Z a-z 0-9 / . _ - is
// content_invalid, for the script path and for the post path.
func TestTS42_BeaconPathAlphabet(t *testing.T) {
	route := `{` + pa + `,` + ti + `,` + ty + `}`
	for _, bad := range []string{`/b"x`, `/b\x`, `/b<x`, `/b x`, `/b>x`, `/b'x`, "/b\nx", `/b;x`} {
		q, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		refuse(t, beaconDoc(`{"script":`+string(q)+`,"post":"/c"}`, route),
			beaconDoc(`{"script":"/c","post":`+string(q)+`}`, route))
	}
}
