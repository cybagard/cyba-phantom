package tlog

import (
	"errors"

	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// Option sets an optional part of Open, OpenLog and LoadOrCreateSigner.
type Option func(*options)

type options struct{ report func() }

// WithSyncFault sets the function that the code calls after a failed fsync
// call (SEC-44). The error must match safefile.ErrFsyncFailed, for any cause.
// A failed open or close does not report. The fsync can be of the tree head,
// of a tile, or of a log directory. It can also be of a key file, of a key
// directory, or of the signer state. The call has no argument, so the report
// holds no path. The kernel can mark the pages of a failed fsync as clean. The
// function must be short and safe to call from more than one goroutine. A nil
// function means no report. The spool does not report.
func WithSyncFault(report func()) Option {
	return func(o *options) { o.report = report }
}

// reportOf returns the report function of opts, or nil.
func reportOf(opts []Option) func() {
	var o options
	for _, f := range opts {
		f(&o)
	}
	return o.report
}

// reportSync calls report when err matches safefile.ErrFsyncFailed. The cause
// can be any error. A joined error matches when one part of it matches. A
// failed open or close of a directory does not match. A failed close of a file
// does not match. A refusal of the directory rule does not match.
func reportSync(report func(), err error) {
	if report != nil && errors.Is(err, safefile.ErrFsyncFailed) {
		report()
	}
}
