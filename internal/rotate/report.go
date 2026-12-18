package rotate

import (
	"fmt"
	"io"

	"github.com/AlexVanchov/hushsql/internal/crypt"
)

// Summary is what one run did, in counts only (for the audit entry).
type Summary struct {
	Rotated    uint64
	Superseded uint64
	Failed     uint64
	Remaining  uint64 // values still under another key afterwards
}

// Report returns the exit code: 0 means an old key holds no value in these targets (or only the census was asked for).
func Report(w io.Writer, st Store, eng *crypt.Engine, targets []Target, opt Options, statusOnly bool) (int, error) {
	code, _, err := ReportSummary(w, st, eng, targets, opt, statusOnly)
	return code, err
}

// ReportSummary is Report with the counts of the run.
func ReportSummary(w io.Writer, st Store, eng *crypt.Engine, targets []Target, opt Options, statusOnly bool) (int, Summary, error) {
	var sum Summary
	if !statusOnly {
		res, err := Run(st, eng, targets, opt)
		for _, c := range res.Columns {
			sum.Rotated += c.Rotated
			sum.Superseded += c.Superseded
			for _, f := range c.Failures {
				fmt.Fprintf(w, "FAILED %s.%s subject=%q reason=%s\n", c.Target, c.Column, f.Subject, f.Reason)
			}
			if n := c.Failed - uint64(len(c.Failures)); n > 0 {
				fmt.Fprintf(w, "FAILED %s.%s: %d more rows not listed\n", c.Target, c.Column, n)
			}
		}
		sum.Failed = res.Failed()
		if err != nil {
			return 1, sum, fmt.Errorf("stopped, run again to continue: %w", err)
		}
	}
	census, err := Census(st, eng, targets)
	if err != nil {
		return 1, sum, err
	}
	sum.Remaining = census.Remaining()
	census.Print(w)
	if statusOnly {
		return 0, sum, nil
	}
	switch {
	case sum.Failed > 0:
		fmt.Fprintf(w, "rotation incomplete: %d rows failed and were left untouched\n", sum.Failed)
		return 1, sum, nil
	case opt.DryRun:
		fmt.Fprintln(w, "dry run: nothing was written")
		return 0, sum, nil
	case census.Stranded() > 0:
		// Retiring the old key would make these unreadable.
		fmt.Fprintf(w, "rotation incomplete: %d values under another key are in columns this tool does not rotate\n", census.Stranded())
		return 1, sum, nil
	case sum.Remaining > 0:
		fmt.Fprintln(w, "rotation incomplete: values were written under another key meanwhile, run again")
		return 1, sum, nil
	}
	fmt.Fprintln(w, "rotation complete")
	return 0, sum, nil
}
