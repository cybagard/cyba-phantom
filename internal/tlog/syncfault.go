package tlog

import (
	"errors"

	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// Option sets an optional part of Open, OpenLog and LoadOrCreateSigner.
type Option func(*options)

type options struct{ report func() }

// WithSyncFault sets the function that the code calls after a failed fsync
// (SEC-44). The fsync can be of the tree head, of a tile, or of a log
// directory. It can also be of a key file, of a key directory, or of the
// signer state. The call has no argument, so the report holds no path. The
// kernel can mark the pages of a failed fsync as clean. The function must be
// short and safe to call from more than one goroutine. A nil function means
// no report. The spool does not report.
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

// reportSync calls report when err comes from a failed fsync of a file or of a
// directory. A refusal of the directory rule also matches safefile.ErrDirSync.
// It has a *safefile.Error, so it does not report. Other steps do not report.
func reportSync(report func(), err error) {
	if report == nil {
		return
	}
	if errors.Is(err, safefile.ErrSync) ||
		errors.Is(err, safefile.ErrDirSync) && !errors.As(err, new(*safefile.Error)) {
		report()
	}
}
