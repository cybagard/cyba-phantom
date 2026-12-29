package event

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// These constants set the caps of the variable fields. Each cap is in bytes.
// Because of the caps, the largest canonical record has a fixed size.
// MaxRecordBytes is more than that size. It allows the worst case, in which the
// encoder writes each byte of a string as a 6-byte escape.
const (
	MaxRecordBytes = 24 << 10
	MaxDetailBytes = 2 << 10
	MaxBodyPrefix  = 4 << 10

	capVhost     = 253
	capMethod    = 16
	capPath      = 2048
	capID        = 64 // session, trap_id and token_id
	capFP        = 128
	capName      = 64
	maxIPText    = 39
	maxEventSize = MaxRecordBytes + MaxBodyPrefix + maxIPText + mintRangeSize
)

// These constants give the limits of a MintRange. They are copies of values of
// internal/token, which this package must not import. A test compares
// MintMaxCount with token.MaxRange. The token package does not export its
// widths. The same test compares the other two limits with 2^42 and 2^20.
const (
	// MintMaxCount is the largest number of tokens in one range.
	MintMaxCount = 68
	// MintCounterLimit is 2^42, the number of values of the token counter.
	MintCounterLimit = 1 << 42
	// MintUnitLimit is 2^20, the number of values of the time unit.
	MintUnitLimit = 1 << 20

	// mintRangeSize is the fixed size that Size counts for a range. It is the
	// set id (8 bytes). It is also the unit, the first counter, the count and
	// issued_at (8 bytes each).
	mintRangeSize = 8 + 4*8
)

// MintRange is the counter range of one render. It names the tokens first to
// first+Count-1 of the time unit Unit. The key set SetID made them. The range
// holds no token text. It goes to the database only, never to the record.
type MintRange struct {
	SetID    [8]byte // the first 8 bytes of the bundle SHA-256
	Unit     uint32  // below MintUnitLimit
	Count    uint8   // 1 to MintMaxCount; 0 means no range in an Event
	First    uint64  // below MintCounterLimit
	IssuedAt int64   // unix ms
}

func (m MintRange) check() error {
	if m.Count == 0 || m.Count > MintMaxCount || m.First >= MintCounterLimit || m.Unit >= MintUnitLimit {
		return errors.New("event: mint range is out of bounds")
	}
	return nil
}

// linkSize is the fixed size that Size counts for a CallbackLink. It is the set
// id (8 bytes), the unit (4 bytes) and the counter (8 bytes). An event has a
// range or a link, never both. Thus linkSize must not be more than
// mintRangeSize. Then MaxEventBytes stays an upper bound of Size. The compile
// fails if linkSize is more than mintRangeSize.
const linkSize = 8 + 4 + 8

const _ = uint(mintRangeSize - linkSize)

// CallbackLink names the token of a callback by the key set, the time unit and
// the counter of the token. The writer uses it to find the mint row of the
// token. It holds no token text. It goes to the database only, never to the
// record.
type CallbackLink struct {
	SetID   [8]byte // the first 8 bytes of the bundle SHA-256
	Unit    uint32  // below MintUnitLimit
	Counter uint64  // below MintCounterLimit
}

func (l CallbackLink) check() error {
	if l.Unit >= MintUnitLimit || l.Counter >= MintCounterLimit {
		return errors.New("event: callback link is out of bounds")
	}
	return nil
}

// Surface is the place of a request where a token was found.
type Surface string

const (
	SurfacePath   Surface = "path"
	SurfaceHeader Surface = "header"
	SurfaceQuery  Surface = "query"
	SurfaceBody   Surface = "body"
)

// FP holds the fingerprint members of a session. A nil member is absent. The
// ja4 member has only the bytes A-Z a-z 0-9 and _.
type FP struct {
	JA4 *string `json:"ja4,omitzero"`
	H2  *string `json:"h2,omitzero"`
	Hdr *string `json:"hdr,omitzero"`
}

// Record is the hashed form of an event. Its fields are ts, session, kind,
// vhost, method, path, status, trap_id, token_id, surface, fp and detail. It
// has no other field: none for an IP, an ip_hmac, a body, a user agent, a
// header value or a cookie. A nil pointer and an empty Detail mean that the
// field is absent. The version member is not a field: it is always 1. A
// number is an int64, never a float.
type Record struct {
	TS      int64    `json:"ts"`
	Session *string  `json:"session,omitzero"`
	Kind    Kind     `json:"kind"`
	Vhost   *string  `json:"vhost,omitzero"`
	Method  *string  `json:"method,omitzero"`
	Path    *string  `json:"path,omitzero"`
	Status  *int64   `json:"status,omitzero"`
	TrapID  *string  `json:"trap_id,omitzero"`
	TokenID *string  `json:"token_id,omitzero"`
	Surface *Surface `json:"surface,omitzero"`
	FP      *FP      `json:"fp,omitzero"`
	Detail  Detail   `json:"detail,omitempty"`
}

type wire struct {
	V int64 `json:"v"`
	Record
}

// Value is one value of a Detail: an int64, a bool or a string.
type Value struct {
	tag byte // 'i', 'b' or 's'; zero when the Value has no type
	i   int64
	s   string
}

func Int(v int64) Value  { return Value{tag: 'i', i: v} }
func Str(v string) Value { return Value{tag: 's', s: v} }
func Bool(v bool) Value {
	if v {
		return Value{tag: 'b', i: 1}
	}
	return Value{tag: 'b'}
}

// MarshalJSON writes the value. A Value that has no type is an error.
func (v Value) MarshalJSON() ([]byte, error) {
	switch v.tag {
	case 'i':
		return strconv.AppendInt(nil, v.i, 10), nil
	case 'b':
		return strconv.AppendBool(nil, v.i == 1), nil
	case 's':
		return json.Marshal(v.s, strict...)
	}
	return nil, errors.New("event: detail value has no type")
}

// Detail is the flat object of the detail member: unique ASCII names and
// values of the types int64, bool and string. It has no nesting. It is at most
// MaxDetailBytes in canonical form. Detail does not check what a string means:
// a producer must not put request-derived text that can hold an address in it.
type Detail map[string]Value

// canonicalize is Canonical. A test replaces it to see the input of the
// encoder.
var canonicalize = Canonical

// maxDetailMembers is the largest number of members of a Detail. With it a
// copy of the map takes a bounded part of the heap.
const maxDetailMembers = 8

var errDetailMembers = errors.New("event: detail has more than " + strconv.Itoa(maxDetailMembers) + " members")

// check tests the number of members, the names and a lower bound of the size.
// It does no encoding. The count comes first, so the loop never sees a map of
// more than maxDetailMembers members. Each member needs at least len(name)+4
// bytes of JSON text: two quotes, a colon and a value of one byte. A string
// value adds its own length. It tests the names in sorted order, so a map
// always gives the same error. The sorted names are in an array on the stack.
func (d Detail) check() error {
	if len(d) > maxDetailMembers {
		return errDetailMembers
	}
	var buf [maxDetailMembers]string
	names := buf[:0]
	for n := range d {
		names = append(names, n)
	}
	slices.Sort(names)
	raw := 0
	for _, n := range names {
		v := d[n]
		if n == "" || len(n) > capName {
			return errors.New("event: detail name is empty or too long")
		}
		for i := 0; i < len(n); i++ {
			if n[i] < 0x20 || n[i] > 0x7e {
				return errors.New("event: detail name is not printable ASCII")
			}
		}
		// The sum is a lower bound of the size of the text. A sum past the cap
		// is too large, so the map is rejected before the encoder sees it.
		if raw += len(n) + len(v.s) + 4; raw > MaxDetailBytes {
			return errors.New("event: detail is too large")
		}
	}
	return nil
}

// JSON returns the canonical text of d, which is the text of the detail
// column. It tests the size of the marshaled text before it calls the
// encoder, so the encoder gets at most MaxDetailBytes.
func (d Detail) JSON() ([]byte, error) {
	if err := d.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(d, strict...)
	if err != nil {
		return nil, errors.New("event: marshal failed")
	}
	if len(b) > MaxDetailBytes {
		return nil, errors.New("event: detail is too large")
	}
	out, err := canonicalize(b)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxDetailBytes {
		return nil, errors.New("event: detail is too large")
	}
	return out, nil
}

// ParseDetail reads the text of a detail column. It accepts only the flat
// form: one object with int64, bool and string values.
func ParseDetail(text string) (Detail, error) {
	bad := errors.New("event: detail text is not a flat object")
	if len(text) > MaxDetailBytes {
		return nil, bad
	}
	dec := jsontext.NewDecoder(strings.NewReader(text), strict...)
	if tok, err := dec.ReadToken(); err != nil || tok.Kind() != '{' {
		return nil, bad
	}
	d := Detail{}
	for dec.PeekKind() != '}' {
		tok, err := dec.ReadToken()
		if err != nil || tok.Kind() != '"' {
			return nil, bad
		}
		// strict sets AllowDuplicateNames(false): the decoder refuses a
		// repeated name. When the map has 8 members, a new name token starts
		// a ninth member. Stop here, before the decoder reads more members.
		if len(d) == maxDetailMembers {
			return nil, errDetailMembers
		}
		name := tok.String() // the next read makes the token invalid
		if tok, err = dec.ReadToken(); err != nil {
			return nil, bad
		}
		switch tok.Kind() {
		case '"':
			d[name] = Str(tok.String())
		case 't', 'f':
			d[name] = Bool(tok.Bool())
		case '0':
			n, err := strconv.ParseInt(tok.String(), 10, 64)
			if err != nil || numberRule(tok.String()) != "" {
				return nil, bad
			}
			d[name] = Int(n)
		default:
			return nil, bad
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, bad
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return nil, bad
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	return d, nil
}

func checkText(name string, p *string, max int) error {
	if p == nil {
		return nil
	}
	if *p == "" || len(*p) > max || !utf8.ValidString(*p) {
		return fmt.Errorf("event: %s is empty, too long or not UTF-8", name)
	}
	return nil
}

// validJA4 tests that s has only the bytes A-Z a-z 0-9 and _, the characters of
// the JA4 form. An empty s is valid here. NewEvent makes an empty JA4 absent.
// The record check refuses a present empty fp.ja4 in checkText.
func validJA4(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return true
}

var errJA4Bytes = errors.New("event: fp.ja4 has a byte outside A-Z a-z 0-9 and _")

// check tests the rules of the record before the record is encoded. Each cap
// is tested here, and Detail.JSON tests the size of the detail text. Thus the
// encoder gets at most MaxRecordBytes.
func (r Record) check() error {
	if !r.Kind.valid() {
		return errUnknownKind
	}
	if r.Session != nil && r.Kind.isSystem() {
		return errors.New("event: a system kind has no session")
	}
	if r.Kind == KindRefused {
		if err := r.checkRefused(); err != nil {
			return err
		}
	}
	fp := FP{}
	if r.FP != nil {
		fp = *r.FP
		if fp == (FP{}) {
			return errors.New("event: fp has no member")
		}
	}
	// This test comes before checkText, so that each value with a bad byte
	// gives errJA4Bytes.
	if fp.JA4 != nil && !validJA4(*fp.JA4) {
		return errJA4Bytes
	}
	for _, c := range []struct {
		name string
		p    *string
		max  int
	}{
		{"session", r.Session, capID}, {"vhost", r.Vhost, capVhost},
		{"method", r.Method, capMethod}, {"path", r.Path, capPath},
		{"trap_id", r.TrapID, capID}, {"token_id", r.TokenID, capID},
		{"fp.ja4", fp.JA4, capFP}, {"fp.h2", fp.H2, capFP}, {"fp.hdr", fp.Hdr, capFP},
	} {
		if err := checkText(c.name, c.p, c.max); err != nil {
			return err
		}
	}
	if r.Surface != nil {
		switch *r.Surface {
		case SurfacePath, SurfaceHeader, SurfaceQuery, SurfaceBody:
		default:
			return errors.New("event: unknown surface")
		}
	}
	if len(r.Detail) > 0 {
		if _, err := r.Detail.JSON(); err != nil {
			return err
		}
	}
	return nil
}

// canonical returns the canonical bytes of r for every kind. It is not
// exported: only EvidenceBytes and CanonicalEvidence give these bytes out.
func (r Record) canonical() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(wire{V: 1, Record: r}, strict...)
	if err != nil {
		return nil, errors.New("event: marshal failed")
	}
	if len(b) > MaxRecordBytes {
		return nil, errors.New("event: record is too large")
	}
	out, err := canonicalize(b)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxRecordBytes {
		return nil, errors.New("event: record is too large")
	}
	return out, nil
}

func (r Record) evidence() error {
	ok, err := r.Kind.IsEvidence()
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("event: kind is not an evidence kind")
	}
	return nil
}

// EvidenceBytes returns the canonical bytes of an evidence record. It returns
// an error for request, beacon and refused records and for an unknown kind.
func EvidenceBytes(r Record) ([]byte, error) {
	if err := r.evidence(); err != nil {
		return nil, err
	}
	return r.canonical()
}

// HashEvidence returns the hash of an evidence record. It calls
// CanonicalEvidence and gives the same errors.
func HashEvidence(r Record) ([32]byte, error) {
	_, h, err := CanonicalEvidence(r)
	return h, err
}

// CanonicalEvidence returns the canonical bytes of an evidence record and the
// hash of these bytes, from one encode. It and HashEvidence are the only
// functions that hash a record. HashEvidence calls it. It returns an error for
// request, beacon and refused records and for an unknown kind.
func CanonicalEvidence(r Record) ([]byte, [32]byte, error) {
	b, err := EvidenceBytes(r)
	if err != nil {
		return nil, [32]byte{}, err
	}
	return b, Hash(b), nil
}

// Clock gives the time of the sensor.
type Clock func() time.Time

// Input holds the values for one event. The values from a request are
// untrusted. ClientIP, BodyPrefix, Mint and Link go to the DB-only part.
// Forwarded is the value of an X-Forwarded-For or Forwarded header. NewEvent
// ignores it. The record and the DB part never hold a forwarded address. Reason
// is for the refused kind only. NewEvent builds the detail from it, and it
// refuses a detail from the caller for that kind. Mint is for the request kind
// only. A nil Mint means no range. Link is for the callback kind only, and only
// with a TrapID and a TokenID. A nil Link means no link.
type Input struct {
	Kind                         Kind
	Session, Vhost, Method, Path string
	TrapID, TokenID              string
	Status                       *int64
	Surface                      Surface
	JA4, H2, Hdr                 string
	Detail                       Detail
	Reason                       RefusedReason
	ClientIP, Forwarded          string
	BodyPrefix                   []byte
	Mint                         *MintRange
	Link                         *CallbackLink
}

// dbOnly holds the values that only the local database keeps. They are never
// in the record.
type dbOnly struct {
	ip         string
	bodyPrefix []byte
	mint       MintRange // present when Count is not 0
	link       CallbackLink
	hasLink    bool // a zero link is a valid value
}

// Event is a record with the DB-only values next to it. The record is the
// value that the DB row and the hashed record both use. NewEvent sets all
// fields. No method changes them later (C2, SEC-15). Each accessor returns a
// value that shares no memory that a caller can change. Strings share bytes
// that cannot change. Go lets a caller assign a whole Event value. The queue
// does not depend on Size after Enqueue, because it keeps the bytes that it
// reserved. Code that uses reflect on the unexported fields can reach the
// stored body prefix. No other package does this.
type Event struct {
	record Record
	db     dbOnly
	size   int
}

// Size returns the size in bytes of the event. It is the canonical record, the
// IP text and the body prefix. When the event has a mint range, Size also
// counts the fixed size of the range. When it has a link, Size counts the fixed
// size of the link. It is at most MaxEventBytes.
func (e *Event) Size() int { return e.size }

// Kind returns the kind of the event.
func (e *Event) Kind() Kind { return e.record.Kind }

// IP returns the client IP text of the event. It is empty when NewEvent got no
// client address.
func (e *Event) IP() string { return e.db.ip }

// BodyPrefix returns a copy of the body prefix. It returns nil when the prefix
// is empty.
func (e *Event) BodyPrefix() []byte {
	if len(e.db.bodyPrefix) == 0 {
		return nil
	}
	return append([]byte(nil), e.db.bodyPrefix...)
}

// Mint returns the mint range of the event by value, and false when the event
// has none.
func (e *Event) Mint() (MintRange, bool) { return e.db.mint, e.db.mint.Count != 0 }

// Link returns the callback link of the event by value, and false when the
// event has none.
func (e *Event) Link() (CallbackLink, bool) { return e.db.link, e.db.hasLink }

// Record returns a deep copy of the record. A change to the copy does not
// change the event.
func (e *Event) Record() Record {
	r := e.record
	r.Session, r.Vhost, r.Method, r.Path = dup(r.Session), dup(r.Vhost), dup(r.Method), dup(r.Path)
	r.TrapID, r.TokenID = dup(r.TrapID), dup(r.TokenID)
	r.Status, r.Surface = dup(r.Status), dup(r.Surface)
	if r.FP != nil {
		r.FP = &FP{JA4: dup(r.FP.JA4), H2: dup(r.FP.H2), Hdr: dup(r.FP.Hdr)}
	}
	r.Detail = maps.Clone(r.Detail)
	return r
}

// dup returns a pointer to a copy of *p, or nil for a nil pointer.
func dup[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// MaxEventBytes is the largest value of Size.
const MaxEventBytes = maxEventSize

const hexDigits = "0123456789ABCDEF"

// RequestPath returns the stored form of a request path. The source is rawPath
// when it is not empty, else path. In rawPath only, a '%' with two hex digits
// is one token. The code writes its digits in upper case and never decodes it.
// The code copies '/'. It writes each other byte as url.PathEscape writes that
// byte alone, so each other '%' gives "%25". The code adds no leading '/'. The
// result has at most capPath bytes and ends before the first token that does
// not fit.
func RequestPath(rawPath, path string) string {
	src, raw := rawPath, rawPath != ""
	if !raw {
		src = path
	}
	var b strings.Builder
	b.Grow(min(capPath, 3*len(src)))
	var tok [3]byte
	step := 1
	for i := 0; i < len(src); i += step {
		step = 1
		t := tok[:1]
		switch c := src[i]; {
		case c == '/':
			tok[0] = c
		case c == '%' && raw && i+2 < len(src) && isHex(src[i+1]) && isHex(src[i+2]):
			step, t = 3, tok[:3]
			tok = [3]byte{'%', upperHex(src[i+1]), upperHex(src[i+2])}
		case keptByte(c):
			tok[0] = c
		default:
			t = tok[:3]
			tok = [3]byte{'%', hexDigits[c>>4], hexDigits[c&15]}
		}
		if b.Len()+len(t) > capPath {
			break
		}
		b.Write(t)
	}
	return b.String()
}

// keptByte reports whether url.PathEscape writes c as it is: a letter, a digit
// or one of "-._~$&+:=@".
func keptByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		strings.IndexByte("-._~$&+:=@", c) >= 0
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func upperHex(c byte) byte {
	if c >= 'a' {
		return c - ('a' - 'A')
	}
	return c
}

// text makes a request-derived string valid: each byte of an invalid UTF-8
// sequence becomes %XX with upper-case hex. Then it cuts the result at a
// character boundary to max bytes. An empty result is absent (nil). It stops
// reading when the output is long enough, so the work is bounded by max.
//
// In path mode, each byte 0x00-0x1F and 0x7F also becomes %XX. The cut is by
// token: a valid rune or an escape. The code stops before the first token that
// does not fit, so it never splits an escape that it writes.
func text(s string, max int, path bool) *string {
	var b strings.Builder
	var esc [3]byte
	for i := 0; i < len(s) && b.Len() < max; {
		r, n := utf8.DecodeRuneInString(s[i:])
		isEsc := r == utf8.RuneError && n == 1 || path && (r < 0x20 || r == 0x7F)
		w := n
		if isEsc {
			w = 3
		}
		if path && b.Len()+w > max {
			break
		}
		if isEsc {
			esc = [3]byte{'%', hexDigits[s[i]>>4], hexDigits[s[i]&15]}
			b.Write(esc[:])
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	out := b.String()
	if len(out) > max {
		cut := max
		for !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	if out == "" {
		return nil
	}
	return &out
}

// NewEvent makes an event from in. ts comes from now (the sensor clock; nil
// means time.Now), never from the request. It returns an error if a rule of
// the record is broken.
func NewEvent(now Clock, in Input) (*Event, error) {
	if now == nil {
		// Wall default for a caller that has no S. The listener passes S. The
		// bait handler, beacon and callback still pass nil, so the store keeps
		// the wall time of their events.
		now = time.Now
	}
	if in.Session != "" && in.Kind.isSystem() {
		return nil, errors.New("event: a system kind has no session")
	}
	// The caller can change *in.Mint while NewEvent runs. NewEvent reads it
	// once, then checks and keeps that copy.
	var mint MintRange
	hasMint := in.Mint != nil
	if hasMint {
		mint = *in.Mint
		if in.Kind != KindRequest {
			return nil, errors.New("event: only a request event has a mint range")
		}
		if err := mint.check(); err != nil {
			return nil, err
		}
	}
	// NewEvent reads *in.Link one time, in the same way.
	var link CallbackLink
	hasLink := in.Link != nil
	if hasLink {
		link = *in.Link
		if in.Kind != KindCallback {
			return nil, errors.New("event: only a callback event has a link")
		}
		if in.TrapID == "" || in.TokenID == "" {
			return nil, errors.New("event: a link needs a trap id and a token id")
		}
		if err := link.check(); err != nil {
			return nil, err
		}
	}
	if in.Kind == KindRefused {
		d, err := in.refusedDetail()
		if err != nil {
			return nil, err
		}
		in.Detail = d
	} else if in.Reason != 0 {
		return nil, errReasonKind
	}
	// The count is tested before the copy. A map of more than maxDetailMembers
	// members is never copied. The event keeps a new map made with only these
	// members. A clone would keep the table size of the map of the caller.
	if len(in.Detail) > maxDetailMembers {
		return nil, errDetailMembers
	}
	if in.Kind == KindRetention {
		if err := in.checkRetention(); err != nil {
			return nil, err
		}
	}
	var detail Detail
	if in.Detail != nil {
		detail = make(Detail, len(in.Detail))
		maps.Copy(detail, in.Detail)
	}
	if err := detail.check(); err != nil {
		return nil, err
	}
	// This code reads the whole JA4 text, also after byte capFP. It does not
	// repair the text.
	if !validJA4(in.JA4) {
		return nil, errJA4Bytes
	}
	r := Record{
		TS: now().UnixMilli(), Kind: in.Kind, Session: text(in.Session, capID, false),
		Vhost: text(in.Vhost, capVhost, false), Method: text(in.Method, capMethod, false),
		Path: text(in.Path, capPath, true), TrapID: text(in.TrapID, capID, false),
		TokenID: text(in.TokenID, capID, false), Detail: detail,
	}
	if in.Status != nil {
		st := *in.Status
		r.Status = &st
	}
	if in.Surface != "" {
		sf := in.Surface
		r.Surface = &sf
	}
	if fp := (FP{text(in.JA4, capFP, false), text(in.H2, capFP, false), text(in.Hdr, capFP, false)}); fp != (FP{}) {
		r.FP = &fp
	}
	db := dbOnly{bodyPrefix: append([]byte(nil), in.BodyPrefix[:min(len(in.BodyPrefix), MaxBodyPrefix)]...)}
	if in.ClientIP != "" {
		a, err := netip.ParseAddr(in.ClientIP)
		if err != nil || a.Zone() != "" {
			return nil, errors.New("event: client IP is not an address")
		}
		db.ip = a.String()
	}
	size := len(db.ip) + len(db.bodyPrefix)
	if hasMint {
		db.mint = mint
		size += mintRangeSize
	}
	if hasLink {
		db.link, db.hasLink = link, true
		size += linkSize
	}
	b, err := r.canonical()
	if err != nil {
		return nil, err
	}
	return &Event{record: r, db: db, size: size + len(b)}, nil
}
