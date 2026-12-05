package tlog

import (
	"errors"
	"syscall"

	"github.com/cybagard/cyba-phantom/internal/safefile"
)

// Option sets an optional part of Open, OpenLog and LoadOrCreateSigner.
type Option func(*options)

type options struct{ report func() }

// WithSyncFault sets the function that the code calls after a failed fsync
// that loses data (SEC-44). The error must be EIO, ENOSPC, EDQUOT or EROFS.
// Other errors do not report. The fsync can be of the tree head, of a tile, or
// of a log directory. It can also be of a key file, of a key directory, or of
// the signer state. The call has no argument, so the report holds no path. The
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

// reportSync calls report when err is a write-back error that loses data. The
// error must match safefile.ErrSync or safefile.ErrDirSync. It must also match
// EIO, ENOSPC, EDQUOT or EROFS. Any other error does not report. Thus a
// refusal of the directory rule does not report. A failed open or close of a
// directory reports only with one of these four errors.
func reportSync(report func(), err error) {
	if report == nil {
		return
	}
	if (errors.Is(err, safefile.ErrSync) || errors.Is(err, safefile.ErrDirSync)) &&
		(errors.Is(err, syscall.EIO) || errors.Is(err, syscall.ENOSPC) ||
			errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.EROFS)) {
		report()
	}
}
